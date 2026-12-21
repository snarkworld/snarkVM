# snarkvm-pq-address

This development branch implements the account derivation in the 21 December 2026 v0.2 draft and retains the earlier address experiments for comparison. It builds on the [published T-address prototype](https://github.com/snarkworld/snarkVM/commit/d0075c8ef9776b5bab46dfbcd30b863d37ede847). The tests use disposable keys and local ledgers. No mainnet activation or migration deadline is set.

## Account migration with 63-character addresses

On a fresh `dev-network` chain, existing accounts can keep their Aleo address and new accounts can generate an address of the same shape. Use the 63-character address for both public payments and recipient lookup. Balances and public fees use the ordinary `credits.aleo/account` entry. A wallet needs both a signing key and a private viewing key. [`AccountKeys::from_seed`](console/account/src/private_payment.rs) derives both from one uniformly random 64-byte wallet secret. It uses separate BLAKE2b-512 domains for the ML-DSA-65 and ML-KEM-768 seeds. Anyone who learns the backup can sign and read payments. The public verification key alone reveals neither secret.

Use `AccountKeys::generate` with an OS-backed cryptographic RNG to create a wallet and a 64-byte backup. Use `AccountKeys::restore` to check a backup before relying on it. For a migrated account supply the original address, the frozen root from a trusted node and the membership path. For a derived account supply the address and no path. Wallets that generated the two keys independently must keep both seeds. This backup does not recover a lost secret or authorize a late migration with an old Aleo seed.

| When | Existing account | New account |
| --- | --- | --- |
| Blocks 120–159 | Submit `migrate_account` with both new keys. Public spending pauses upon registration. | Wait for the freeze. |
| Block 160 | Validators freeze the address-sorted registry. The wallet can save its membership path. | Derive an address locally. |
| From block 161 | Sign with ML-DSA and supply the frozen path. | Sign with ML-DSA. Publish the viewing **public** key only if senders need to look it up. |

### How a new address is derived

The wallet hashes each public key separately. The order and encoding are part of the address format.

```text
key_digest     = BLAKE2b-512(0x01 || ML-DSA-65 verifying key)
sharing_digest = BLAKE2b-512("aleo/pq/sharing/v1" || ML-KEM-768 encapsulation key)
address        = HashToGroupPSD8(pack_le(key_digest || sharing_digest))
```

The wallet packs the 128 bytes into five Aleo fields in little-endian order using the field data-bit width. Both digests retain all 512 bits. The same keys give the same address across networks. Transactions, migration proofs and record openings still bind to the chain.

**Use a fresh development ledger for v0.2.** The derived addresses, frozen roots and account circuit keys differ from earlier test runs. Migrated accounts keep their original Aleo address. Earlier ledgers lack the signer retirement index and the record input slots.

### Registration and public payments

1. Create the signing identity with `TAddress::from_ml_dsa_65_public_key`. Pass it to `RecordDecryptionKey::destination` to build the wallet destination. The identity commits to the verification key. The directory entry contains that identity and the full ML-KEM encapsulation key.
2. For an existing owner, use `SignedBuiltin::migrate_account`. The old account approves the signing and sharing keys with two differently tagged signatures over the full intent. A [Varuna proof](synthesizer/snark/src/alias_record.rs) checks both signatures against the owner without publishing the signatures or legacy compute key. The new ML-DSA key signs the same transaction. Validators check that signature natively and reject a repeated owner, signing identity or sharing key in the migration window.
3. The [VM](synthesizer/src/vm/builtin.rs) stores the signing association in `aliases` and `alias_signers`, the destination in `sharing_keys` and the sharing digest in `sharing_owners`. Each migration leaf includes a network and genesis domain, the original owner and the five fields containing both key digests. Earlier signing-only registrations use distinct leaves and grant no receiving key.
4. For a new account use [`ZAddress::derived_address`](console/account/src/payment_address.rs). There is no corresponding legacy wallet secret. Anyone can fund the public balance. Use `SignedBuiltin::publish_account` to add a directory entry after funding the fee. Publication requires a signature, costs a fee and leaves the frozen root unchanged.
5. Use `SignedBuiltin::transfer_account` with the recipient's ordinary address. Migrated senders supply the root and path from `VM::alias_witness`. A new sender omits both and the VM recomputes its address. The transfer works before publication.

### Looking up a receiving key

A sender who knows only the 63-character address can query the development node. For example, use `GET /v2/testnet/account/{owner}/sharing-key` to fetch the destination and `GET /v2/testnet/account/{owner}/migration-proof` to fetch a migrated account’s membership proofs. A derived address has no migration proof. An unpublished address has no directory entry. Either lookup returns JSON `null` when its entry is absent. Queries reveal the address to the node.

At the freeze, validators sort owners by their binary address and build two depth-32 trees from the same leaves. Poseidon supplies the membership proof for the request circuit. A second tree uses BLAKE2b-512 for every leaf, empty node and branch, with separate domains and the level included in each branch. The [wallet verifier](console/account/src/alias.rs) checks the full 64-byte digest. The ledger stores it as three little-endian chunks of 22, 22 and 20 bytes in `credits_t.aleo/alias_root` at keys `1u8`, `2u8` and `3u8`. Key `0u8` holds the Poseidon root. Start a fresh development chain to include these writes at block 160.

A wallet must obtain the genesis and all four root fields from an independently trusted chain. For a migrated owner, check both paths against those values with `ZAddress::verify_migration` and `MigrationProof::verify`. A wallet can save these paths permanently. For a new owner, use `ZAddress::from_account_parts(owner, key_digest, sharing_key)` with the expected public address, 64-byte signing digest and 1,184-byte sharing key. Obtain the pair from the returned destination via `key_digest()` and `encryption_key()`, or directly from the recipient. The sender can check the address and mint a record without learning the full ML-DSA verifying key. Treat a missing or inconsistent key as a failed lookup. The signing key and the viewing key come from separate domains of the secret wallet seed. Publishing the ML-DSA public key does not give a third party the ability to read the wallet’s records.

### Deploying a program and paying fees

After the registry freezes, a migrated or derived account can deploy a program and pay the public fee from its own balance. Use [`VM::deploy_with_account`](synthesizer/src/vm/deploy.rs) on a local ledger or `deploy_account_with_query` with a trusted genesis, frozen root and ledger query. The constructor sees the same 63-character `program_owner` as before. For example, a vault can restrict upgrades with `assert.eq program_owner <issuer>;`.

The deployment commits to the signing identity. A version 3 owner certificate carries the ML-DSA public key and authorization for that program, genesis, address and deployment ID. The matching [public fee](ledger/block/src/transaction/fee/mod.rs) proves the link between the address and the signing identity. Validators require the same owner and signing identity for later upgrades. A registered owner cannot switch back to a legacy signature after the freeze. This account path is separate from the earlier program-specific pairing experiment.

A version 2 fee carries the ordinary `credits.aleo/fee_public` transition, its proof and an account authorization. The signature covers the chain, frozen root, payer, state root, proof and transition, including the fee amounts and target ID. Validators check the proof against the account circuit and debit the base and priority fees from `credits.aleo/account`. When a valid execution fails in finalize, the program writes roll back and the fee is charged once. Legacy public fees retain version 1. Legacy private fees use version 3 from block 161.

### Ordinary execution and program records

Consider a program that mints a private receipt for a customer. The customer later redeems it. The [ledger test](ledger/src/tests.rs) uses a migrated account as the issuer and a newly derived account as the customer. The program sees standard Aleo addresses for both.

1. Call [`VM::execute_with_account`](synthesizer/src/vm/execute.rs) with the issuer, its ML-DSA signing key, `None` to pay its own public fee, the deployed function and its inputs. Supply a verified recipient for each record output, in order. A remote wallet can use `execute_account_with_query` with a trusted genesis, root and ledger query.
2. The VM prepares a fresh transition and runs the deployed function in the ordinary proof system. The [request circuit](circuit/program/src/request/verify.rs) checks the input IDs, transition commitments and authenticated signer. A private selector chooses between frozen membership and direct derivation. The circuit evaluates both rules for the signer and each recipient. A public commitment binds the private signer fields to the account authenticated by the node. Each supported function has a separate locally synthesized proving and verifying key for this layout. The legacy circuit keys remain available for legacy executions.
3. The wallet encapsulates a fresh ML-KEM-768 secret per record. The [output circuit](circuit/program/src/response/from_outputs.rs) checks the recipient relationship and record owner, derives a record view key from the secret opening, recipient fields and encapsulation digest, and proves the record commitment, symmetric encryption and ciphertext checksum. A separate commitment domain keeps the two spending rules disjoint.
4. The issuer signs the completed transition, program revision, state root, proof, network context and ordered encapsulations. The node verifies ML-DSA-65 natively. The [version 2 execution](ledger/block/src/transaction/execution/mod.rs) carries the authorization inside a standard `Transaction::Execute`. Legacy executions through the freeze retain version 1. An eligible legacy account can still sponsor the fee by supplying its private key to the wallet API. The issuer’s address and public verification key are visible.
5. The customer calls `Execution::scan_account_records` on a confirmed execution with its address, destination, viewing key and the record names in output order. The wallet returns the commitment, plaintext and record view key for each output it can open and verify. Use `open_account_record` for one known output. To redeem the receipt, pass the plaintext record and its view key to the next call. The circuit recomputes the commitment, owner, serial number and tag. Ordinary ledger inclusion and spent-serial checks apply. The program’s existing finalize logic writes the result.

The account path proves one user function with local closures, public and private plaintexts, local records and a future. The VM rejects calls to other functions, dynamic dispatch and external or dynamic records. The system fee function has its own account proof.

### Spending a record created before migration

The record stays at its original commitment. The wallet needs the plaintext and a private certificate for each historical input. A backup of the new account seed alone cannot recover old ciphertexts.

1. Scan with the original viewing key. For each unspent version 1 record from a supported user program, call [`HistoricalRecord::prepare`](synthesizer/snark/src/alias_record.rs) offline with the old private key, program ID, record name and plaintext. Back up the certificate and plaintext securely. The certificate contains the record view key. It does not contain the old seed.
2. The certificate proves that the original seed yields the owner, serial number and tag for the commitment. It neither spends the record nor locks it. Check that the record is still unspent. Test recovery with `HistoricalRecord::open` before retiring a backup.
3. After the freeze, call [`VM::execute_with_account_inputs`](synthesizer/src/vm/execute.rs) with the migrated sender, ML-DSA key and one opening per local record input. Use `AccountInput::Historical(&certificate)` for an old record or `AccountInput::Current(view)` for an account output. Remote wallets use `execute_account_inputs_with_query`.
4. Each historical input carries a public digest and proof. The execution circuit requires frozen membership and checks the original program commitment, owner, serial number and tag. Validators verify the certificate and ledger inclusion. The original serial becomes spent. New outputs use account encryption.

The certificate does not change the original ciphertext. Existing private credits use the separate [protection flow](#protect-and-spend-an-existing-private-credits-record). Version 0 records are outside both flows.

### Legacy signers and sponsors

From block 161 every legacy execution and private legacy fee on a fresh development chain carries a version 3 proof. It binds the root transition commitments to a stable hash of the signer’s address. The VM checks that hash against `credits_t.aleo/retired_signers`. A public fee exposes the payer address and allows a direct lookup. The VM checks the execution and fee separately. A sponsor cannot restore a retired signer’s authority.

Registration and publication populate the retirement index. Unregistered owners retain legacy spending with the additional proof. **Privacy cost** – observers can link the same signer across legacy executions and private fees and test known addresses against the hash. The transition view key stays private. Programs checking a separate signature as application data still apply their own policies.

### Proof and consensus boundaries

Active proofs check the account relationship through Poseidon, bind supplied key digests and constrain symmetric encryption. The [BLAKE2b circuit](circuit/program/src/request/migration.rs) computes both key digests and checks a 32-level path against all three root fields. It is separate from the active execution proof. Wallets verify the full BLAKE2b path. Validators verify ML-DSA natively. The signed execution binds each encapsulation, but the circuit does not prove ML-KEM encapsulation. Recipients should verify the decrypted record before crediting a payment.

[`Ledger::preview_validator_migration`](ledger/src/get.rs) builds a candidate roster for selected legacy validators at a future even round. It checks each replacement against the frozen directory and preserves stake, commission, open status and committee order. The preview leaves live consensus unchanged. Operators still need a coordinated signing-key handoff, historical lookback, staking and reward handling. Registration alone does not transfer control of a validator’s bond or withdrawal authority.

The circuit tests compare BLAKE2b against known messages at the 128-byte block boundary, both wallet key digests and every level of a three-entry migration tree. Hashing the keys took 1,669,798 constraints. Each branch took 126,825 constraints. The full 32-level membership check took 4,170,349 constraints for both a valid path and a path with a changed high bit. These counts exclude signature and key agreement checks.

### Five-validator test with v0.2 accounts

On 21 December 2026 five loopback TestnetV0 validators ran a fresh development ledger through height 565. They retained their original consensus keys. The migrated issuer and derived customer paid from their own balances.

| Block | Confirmed operation | Fee in microcredits |
| --- | --- | ---: |
| 124 | Migrate the issuer and register its receiving key | 13,118 |
| 193 | Send 2,000,000 microcredits to a derived customer | 9,733 |
| 195 | Spend 50 microcredits before publishing the customer's key | 7,314 |
| 197 | Publish the customer’s receiving key | 10,321 |
| 242 | Deploy `pq_vault.aleo` with an owner check | 102,889,147 |
| 371 | Validate the amount in a closure and mint a private 47-unit receipt | 13,008 |
| 490 | Redeem the receipt and write 47 under the customer’s address | 11,200 |

All five nodes rejected an old-key built-in debit. For a sponsored old-key execution and a separate execution missing its signer proof, the REST endpoint acknowledged custody. All five validators logged the corresponding rejection and neither transaction confirmed.

One validator was killed while checking the mint during a concurrent build. Four ledgers reached height 371 and one reached 370. On resuming the same ledgers, all five reported the original mint at 371. The customer opened the receipt. The issuer’s viewing key failed. After redemption, the driver reconciled both balances and compared the seven receipts and their state roots. The validators rejected a conflicting spend before and after a further restart. All five shut down cleanly.

The [ledger test](ledger/src/tests.rs) also covers an account-authorized program upgrade, refusal of the old upgrade signature, a failed call that pays its fee once, tampered fees, and replay from serialized blocks. These tests cover a newly minted vault record. Existing token programs and historical records have their own authorization and delivery requirements.

### Earlier four-validator test with a legacy sponsor

On 21 December 2026, four loopback TestnetV0 validators ran a fresh development chain with the account directory enabled. A disposable snarkOS build linked to this VM and a Rust test wallet ran the following scenario.

| Block | What the validators and wallet checked |
| --- | --- |
| 128 | The issuer migrated its existing address. A public debit signed with its old key failed. |
| 160–208 | The registry froze. A newly derived customer received public funds, spent some before publishing its receiving key, then published it. All four nodes agreed on the key and proof lookups. |
| 258 | A legacy sponsor deployed `pq_vault.aleo`. |
| 363 | The migrated issuer called `mint` through an ordinary execution. The customer decrypted a private receipt for 47 units. The issuer’s viewing key could not open it. |
| 517 | The customer called `redeem` through a second execution. Finalize wrote 47 under the customer’s address in the public `redeemed` mapping. |
| 574 and 631 | Validators rejected another transaction spending the same input. The wallet rechecked all seven receipts and the record after restarting the nodes. The spent input still pointed to the original redemption. |

For these executions the REST endpoint checks the fee before handing the transaction to the validator. HTTP 200 means the node took custody. The first test driver expected HTTP 422 and stopped. After resuming the same ledgers, the driver verified each validator’s spent-input error and queried the confirmed transaction and input indexes. It repeated those checks after another restart.

The first mint took 234 seconds from REST admission to confirmation on all four validators. Redemption took 125 seconds. Each validator synthesized circuit keys on first use and shared the host with other builds. This run establishes functional behavior. Production use would require measuring and bounding that work.

### What happens to existing USDCx

The opt-in ledger test in `ledger/tests/usdcx_migration.rs` uses [USDCx edition 1](https://api.explorer.provable.com/v2/mainnet/program/usdcx_stablecoin.aleo?metadata=true) and its three edition 0 imports. It loads the programs locally, initializes 20 test USDCx, and uses the deployed freeze-list initializer’s empty root. The wallet moves 10 USDCx into a private `Token` record at height 116, migrates at 121 and checks both holdings at 161. The test uses a development ledger and local state. It does not deploy the issuer’s programs or transact on mainnet.

The original-program test sends 1 public USDCx from the same balance with the new key, checks refusal of sponsored and self-funded old-key transfers, and spends the original private token through `split` and `join`. The wallet checks the original serial and tag, decrypts 3 and 7 and recombines them into 10. This is a same-owner operation. A private payment to another user also needs an authenticated destination for the fixed compliance address. The original-program fixture has no such entry.

A separate test, `usdcx_private_payment_with_test_auditor`, substitutes a disposable compliance address in a local copy of the program. It checks a payment of 3, change of 7 and the encrypted audit record. That result applies only to the modified program. It does not establish that the issuer has published a key.

To rerun, set `USDCX_SOURCE` to a directory with unmodified Aleo instructions for `usdcx_stablecoin.aleo`, `usdcx_freezelist.aleo`, `usdcx_multisig_core.aleo` and `merkle_tree.aleo` at the editions above.

```sh
RUST_MIN_STACK=67108864 cargo test --locked -p snarkvm-ledger --features dev-network,test-helpers,snarkvm-console/filesystem --test usdcx_migration -- --ignored --nocapture
```

### Public calls through a built-in transaction

Suppose an application stores a counter under `self.signer`. The user can call it after migration and update the same entry. For a new account, the program sees the derived 63-character address. In both cases the program receives an ordinary Aleo `address`.

1. Build an [`AccountProgram`](ledger/block/src/transaction/builtin/notes.rs) with the program ID, edition, checksum field, function name and ordered public literals. Supply the chain context, frozen root, account destination and signing key to `sign`. Only migrated accounts supply a path.
2. Validators check the ML-DSA signature over the entire request. A [Varuna proof](synthesizer/snark/src/alias_record/notes.rs) binds its intent to the account and proves either frozen membership or address derivation. The proof hides the path. The account, key commitments, program and arguments are public. The public registry can reveal which route a signer used.
3. The VM checks the program version and restrictions. It [evaluates the instructions](synthesizer/process/src/stack/evaluate.rs) with the authenticated account as both signer and caller. It runs the resulting future in the program's finalize scope. A failed finalize rolls back program writes and keeps the fee. A stale edition or checksum fails admission.

This development entry point is `execute_account` (tag 20). It allows a single function with up to 16 fixed-width public literals, 1,024 encoded request bytes, 32 instructions, one future and 16 finalize commands. The fixed compute charge is 100,000 microcredits plus storage. The VM rejects a higher estimated finalize cost. Imports, nested calls, awaits, private inputs, record inputs and protocol programs are outside this path. The VM checks legacy execution authority independently of the fee payer after the freeze.

### Encrypted credits on chain

Use `VM::account_destination` to resolve a recipient. When using an external directory, verify a migrated entry with `ZAddress::verify_migration` and an independently trusted root. For a new recipient, recompute the address from the supplied destination. An unpublished recipient can share that destination directly. Stop if the keys are missing or fail verification.

A [`NoteRequest`](ledger/block/src/transaction/builtin/notes.rs) deposits public credits, spends one encrypted note into one or two outputs, or withdraws a whole note to the sender's public balance. The signer pays a public fee in all three cases. Each output carries an ML-KEM encapsulation, a masked amount and a commitment. The recipient scans confirmed `transfer_notes` transactions, calls `AccountNote::open` and checks the commitment's unspent status in `account_notes`. A spent commitment stays in the mapping with value `false`.

The [note circuit](synthesizer/snark/src/alias_record/notes.rs) checks the sender and each active output against the frozen tree or the derived address rule. It proves input ownership, 64-bit amount conservation and consistency between the output commitment and masked amount. The wallet performs ML-KEM and derives the mask secret. The circuit does not prove correct encapsulation, so a malicious sender can create an unreadable output. A wallet should count a payment only after successful decryption and commitment verification.

For a payment with one or two v1 `credits.aleo/credits` records, call `NoteRequest::sign_records`. Each `transfer_records` output (tag 21) carries the encrypted owner, amount, nonce, record commitment and a proof. The proof checks the same note commitment as the payment proof. It derives a separate record view key from the private opening and encapsulation context, runs Aleo's symmetric record encryption, and checks the v1 commitment and ciphertext checksum. The recipient calls `SignedBuiltin::open_record` on the confirmed transaction to verify the decrypted owner, amount and commitment.

Spend each delivered payment once through `NoteRequest` using its note opening. The corresponding record is a representation of that same value. It creates no second entry in the ordinary record pool. The legacy `credits.aleo/split` function cannot consume this delivery. Historical records keep their original ciphertexts and serial numbers. A wallet must still protect those records individually as described below.

The public fee payer, input commitment, output count and public deposits or withdrawals are visible. A spend links back to the earlier output. A single-output deposit reveals the value by inference. This native credits format is separate from ordinary program records. It does not replace the request preamble of arbitrary programs, re-encrypt historical ciphertexts, or change program upgrade authority. The prototype retains Varuna and the existing Poseidon tree. It makes no system-wide post-quantum security claim.

## Compatibility with the earlier wallet formats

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

### Signing-only alias compatibility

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
3. **Pay after the freeze.** For a three-key migration, call `AliasRecord::with_destination` on the saved or restored opening first. Call `AliasRecord::transfer` with the saved opening, ML-DSA key, frozen alias witness, recipient's legacy address and amount. The transaction proves alias membership and proves that the encrypted payment and change conserve the input amount. The VM verifies the signature, removes the protection, records the original serial and tag as spent, and indexes both outputs. The original public account pays the fee. An unregistered recipient can use standard Aleo record functions. A migrated owner needs to protect legacy change before spending it with the replacement key.

The sender's identity, fees and link between protection and spending are public. The recipient and amounts stay encrypted. Each output, including change, is a standard Aleo record with legacy encryption and spending rules. Send these outputs only to recipients with a legacy view key. A derived account cannot decrypt them. Protecting another record requires the original signing key again. This path does not cover arbitrary program records or version 0 records. The prototype uses Aleo's existing proof system and does not establish post-quantum security for the whole chain.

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

The [VM tests](synthesizer/src/vm/builtin.rs) check local authorization, equality, address literals and mapping reads. The two address families have different circuit layouts. The two public transfers and the private-to-public credits transfer have additional proof keys in this prototype. A user program can evaluate these inputs locally and use them in views. Proving such a program with a wider address argument requires a compatible deployment and key design. The account execution path uses standard 63-character addresses in program inputs and records. A balance lookup confers no spending authority.

## What the comparison exercises

- **Direct migration.** A development VM test transfers Maya's 40 credits from the legacy account into the short account using a long destination. The legacy account pays the network fee from a separate reserve. Maya spends from the short account with ML-DSA. Built-in validator and delegator tests check stake, eligibility, withdrawals and claims.
- **Alias migration.** The [development ledger test](ledger/src/tests.rs) registers an original pair and a three-key migration, rejects conflicting registrations, seals the tree and spends with each new key. It also funds a derived account, pays before directory publication, exercises the same program from both accounts, deposits 100,000 microcredits, delivers a 40,000 record with 60,000 in change, rejects a second spend and withdraws the payment. A second ledger replays the blocks from bytes. The older in-memory `AliasRegistry` remains a separate wallet experiment. It shares the leaf encoding but uses insertion order and its own nonce rules.
- **Private record spending.** The [ledger test](ledger/src/tests.rs) protects a 10-credit record, rejects a prepared legacy spend, pays 4 credits and returns 6 in change. It checks the freeze boundary, competing payments, attempts to pay private fees with the protected record, public fee debits, index rollback and replay. The recipient spends the new record with `credits.aleo/split`.
- **Optional record conversion.** From development height 120, a legacy holder can prove `credits.aleo/transfer_private_to_public` with a short recipient at input 1. The amount and recipient become public. Change stays in a record owned by the legacy address. The [ledger test](ledger/src/tests.rs) creates a 10-credit record, checks that a local alias leaves it intact, spends it with the legacy key and checks both ledgers reject a second spend. The wallet registry has no authority over this proof. The separate exit-window model sets no consensus deadline.
- **Program upgrades.** From the same height, [VM::deploy_with_program_alias](synthesizer/src/vm/deploy.rs) supports an existing program whose constructor consists of `assert.eq program_owner <admin>;`. Supply the legacy administrator key and ML-DSA key on the first paired upgrade. Later upgrades use the stored public certificate and a fresh ML-DSA signature. A separate legacy account can pay the public fee. The program address, original admin identifier and constructor stay fixed. This permanent assignment applies to one program. It confers no rights over other programs, records or balances. There is no key rotation or recovery path in this experiment.
- **Deployment format.** The paired owner uses version 2 and binds the network, genesis, program, original admin and replacement signer. A version 4 deployment includes that signer in the deployment ID, which the ML-DSA key signs as part of the authorization. The VM compares the signer with the last accepted edition. Verification-key amendments retain the edition’s original authority. Ordinary deployments keep their existing wire formats.
- **Private delivery.** The Rust wallet seals each output with a fresh ML-KEM-768 encapsulation. Its 32-byte shared secret keys one AES-256-GCM invocation. The authenticated data binds the domain, payment context, count, index, complete long address and encapsulation. The Rust tests check two independently encrypted outputs, wrong keys, tampering, missing delivery, rotation and ML-DSA spend authorization. A separate Node.js test decrypts an output produced by Rust. Each sample output has a 1,088-byte encapsulation, 12-byte nonce, 73-byte encrypted owner and amount, and a 16-byte tag. These are experimental wallet choices. The envelope adds 32 bytes of payment context and a two-byte count. The application must authenticate the BLAKE2b-512 delivery ID independently and check the required recipients. An intact envelope alone cannot prove that a malicious sender encrypted the right data.

The offline AES-GCM envelope has no ledger value. The on-chain paths use encrypted credits notes or ordinary program records as described above.

Run the comparison from the repository root. Only the cross-language test needs Node.js 24.7 or newer with ML-KEM support.

```sh
cargo test --locked -p snarkvm-console-account --test t_address --test alias --test private_payment --test validator --features snarkvm-console-network/dev-network
cargo test --locked -p snarkvm-console-account --lib private_output_authenticates
cargo test --locked -p snarkvm-ledger-block -p snarkvm-console-account --lib --test private_payment -- legacy_fee_storage_is_unchanged legacy_execution_storage_is_unchanged migration_digest_covers_non_power_of_two_registries
cargo test --locked -p snarkvm-console-account --test private_payment -- --ignored private_payment_interop
cargo test --locked -p snarkvm-circuit-program --features snarkvm-console/dev-network --lib -- test_account_address_constraints test_native_address_constraints
cargo test --locked -p snarkvm-ledger-block --test builtin_transfer private_alias_bodies_require_activation_and_legacy_owner
RUST_MIN_STACK=67108864 cargo test --locked -p snarkvm-ledger-block --test builtin_transfer --features snarkvm-console/dev-network
RUST_MIN_STACK=67108864 cargo test --locked -p snarkvm-synthesizer --features dev-network --lib -- vm::builtin::tests::
RUST_MIN_STACK=67108864 cargo test --locked -p snarkvm-ledger --features dev-network --lib -- test_builtin_public_transfers_on_local_ledger test_frozen_account_alias_ledger test_alias_private_record_spend test_migrated_private_record_spend
RUST_MIN_STACK=67108864 cargo test --locked -p snarkvm-synthesizer-snark --features snarkvm-console/dev-network,snarkvm-console/filesystem --lib -- alias_circuit_matches_native_membership alias_record::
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

The `dev-network` build enables tagged account keys and initializes fourteen `credits_t.aleo` mappings at height 120. The development base-fee minimum for a transfer is 1,000 microcredits plus the storage charge for the full signed transaction. The payer authorizes the amount, base fee, priority fee, network, genesis, state root, expiry and salt together. The transaction ID commits to this intent. A confirmed action failure keeps only the fee debit. Both confirmed outcomes keep the same intent ID. A failed admission can be resubmitted. If the ledger records an ID as aborted, the node's existing duplicate rules require a fresh salt and signature for another attempt.

The [100-credit transfer fixture](ledger/block/tests/fixtures/builtin_transfer_in_v1.json) fixes the binary intent and transaction ID. The 21 December 2026 rehearsal used a disposable snarkOS build linked to this VM and a Rust test wallet. The node copy included a V25 message-version entry. Four TestnetV0 validators ran in a loopback-only network. These checks apply to the development schedule.

| Block | Result observed on all four validators |
| --- | --- |
| 126 | A legacy account migrated. The validators rejected a subsequent public debit signed with the old key. |
| 160–190 | The frozen root matched the wallet's tree. A derived account received funds, spent them and then published its receiving key. |
| 203–250 | The wallet deployed `pq_counter.aleo`. Its `save` function wrote 41 under the migrated signer and 42 under the derived signer. |
| 309–491 | The wallet deposited 100,000 microcredits, encrypted 40,000 for the recipient and 60,000 in change, and opened both records. A duplicate spend failed. The recipient withdrew 40,000. |
| 518–605 | The validators stopped and restarted. The wallet verified all ten receipts, balances, program entries and note states. The validators rejected the duplicate again. |

The application ran through `execute_account`. The test wallet read the directory through ordinary mapping queries and constructed the one-entry migration path locally. The wallet lookup endpoints described above serve these paths on a fresh development chain.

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
