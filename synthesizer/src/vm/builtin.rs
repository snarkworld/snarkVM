// Copyright (c) 2019-2026 Provable Inc.
// This file is part of the snarkVM library.

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at:

// http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use super::*;

use console::{
    account::{AliasRegistry, MigrationProof, TAddress, ZAddress},
    network::MerklePath,
    types::{Boolean, U32},
};
use snarkvm_ledger_block::{BuiltinAction, BuiltinAddress, SignedBuiltin};
use snarkvm_ledger_committee::{MAX_DELEGATORS, MIN_DELEGATOR_STAKE, MIN_VALIDATOR_SELF_STAKE, MIN_VALIDATOR_STAKE};
use snarkvm_ledger_store::FinalizeStorage;
use snarkvm_synthesizer_snark::{LegacySigner, RecordOpening};

/// The protocol-owned program ID for native transparent credits.
pub const CREDITS_T_PROGRAM_ID: &str = "credits_t.aleo";

/// The maximum number of confirmed built-in calls in a block.
pub(super) const MAX_BUILTINS_PER_BLOCK: usize = 64;

const CREDITS_T_SCHEMA: &str = r"
program credits_t.aleo;

struct bond_state:
    validator as [u8; 65u32];
    microcredits as u64;

struct unbond_state:
    microcredits as u64;
    height as u32;

struct committee_state:
    is_open as boolean;
    commission as u8;

mapping bonded:
    key as [u8; 65u32].public;
    value as bond_state.public;

mapping unbonding:
    key as [u8; 65u32].public;
    value as unbond_state.public;

mapping committee:
    key as [u8; 65u32].public;
    value as committee_state.public;

mapping delegated:
    key as [u8; 65u32].public;
    value as u64.public;

mapping withdraw:
    key as [u8; 65u32].public;
    value as [u8; 65u32].public;

// The committee count is stored at 0u8 and the delegator count at 1u8.
mapping metadata:
    key as u8.public;
    value as u32.public;

mapping pool:
    key as u8.public;
    value as u64.public;

mapping aliases:
    key as address.public;
    value as [u8; 65u32].public;

mapping alias_signers:
    key as [u8; 65u32].public;
    value as address.public;

mapping alias_root:
    key as u8.public;
    value as field.public;

mapping protected_records:
    key as field.public;
    value as field.public;

mapping sharing_keys:
    key as address.public;
    value as [u8; 1249u32].public;

mapping sharing_owners:
    key as [u8; 64u32].public;
    value as address.public;

mapping retired_signers:
    key as field.public;
    value as boolean.public;

mapping account_notes:
    key as field.public;
    value as boolean.public;
";

type DirectoryEntry<N> = (ZAddress, Option<(Field<N>, MerklePath<N, 32>, MigrationProof)>);
type FrozenRegistry<N> = (Field<N>, Option<MerklePath<N, 32>>, [Field<N>; 3], Option<MigrationProof>);

/// The outcome of applying an authorized native transaction in the block's speculative state.
pub(super) enum BuiltinOutcome<N: Network> {
    Unauthorized,
    UnpayableFee,
    Accepted(Vec<FinalizeOperation<N>>),
    Rejected(FinalizeOperation<N>),
}

impl<N: Network, C: ConsensusStorage<N>> VM<N, C> {
    /// Returns the native transparent-credit schema at or after its activation height.
    pub fn credits_t_program_at(height: u32) -> Result<Option<Program<N>>> {
        if N::CREDITS_T_ACTIVATION_HEIGHT.is_some_and(|activation| height >= activation) {
            Ok(Some(CREDITS_T_SCHEMA.parse()?))
        } else {
            Ok(None)
        }
    }

    /// Reserves the native namespace from genesis on development chains with the M1 schedule.
    pub(super) fn ensure_credits_t_namespace(transaction: &Transaction<N>) -> Result<()> {
        if N::CREDITS_T_ACTIVATION_HEIGHT.is_none() {
            return Ok(());
        }
        if let Transaction::Deploy(_, _, _, deployment, _) = transaction {
            let native_id = ProgramID::from_str(CREDITS_T_PROGRAM_ID)?;
            ensure!(deployment.program_id() != &native_id, "Cannot deploy '{CREDITS_T_PROGRAM_ID}'");
            ensure!(
                !deployment.program().imports().contains_key(&native_id),
                "Cannot statically import '{CREDITS_T_PROGRAM_ID}'"
            );
        }
        Ok(())
    }

    fn directory_entry(&self, owner: Address<N>) -> Result<Option<ZAddress>> {
        let entry = self.finalize_store().get_value_confirmed(
            CREDITS_T_PROGRAM_ID.parse()?,
            "sharing_keys".parse()?,
            &Plaintext::from(Literal::Address(owner)),
        )?;
        entry
            .map(|value| {
                let Value::Plaintext(bytes) = value else { bail!("Malformed directory entry") };
                ZAddress::from_bytes_le(&read_bytes::<N, { ZAddress::SIZE_IN_BYTES }>(bytes)?)
            })
            .transpose()
    }

    /// Resolves a receiving key against the sealed migration tree or the derived public identifier.
    pub fn account_destination(&self, owner: Address<N>) -> Result<Option<ZAddress>> {
        Ok(self.account_entry(owner)?.map(|(destination, _)| destination))
    }

    /// Returns both proofs for a migrated account and no path for a derived account.
    pub fn account_entry(&self, owner: Address<N>) -> Result<Option<DirectoryEntry<N>>> {
        ensure!(N::CREDITS_ALIAS_FREEZE_HEIGHT.is_some(), "Account directory disabled");
        let Some(destination) = self.directory_entry(owner)? else { return Ok(None) };
        let genesis = self.block_store().get_block_hash(0)?.context("Missing directory genesis")?;
        let paired = self.finalize_store().get_value_confirmed(
            CREDITS_T_PROGRAM_ID.parse()?,
            "aliases".parse()?,
            &Plaintext::from(Literal::Address(owner)),
        )?;
        let proof = if let Some(signer) = paired {
            ensure!(signer == Value::from(t_key(&destination.signing_identity())), "Directory signer mismatch");
            let (root, path, strong) = self.account_witness(owner)?;
            destination.verify_migration::<N>(genesis, owner, root, &path)?;
            strong.verify::<N>(genesis, owner, &destination, &self.account_root_fields()?)?;
            Some((root, path, strong))
        } else {
            ensure!(destination.derived_address::<N>()? == owner, "Incorrect derived account");
            None
        };
        Ok(Some((destination, proof)))
    }

    /// The registry is immutable once the freeze block has been committed.
    pub fn account_root(&self) -> Result<Field<N>> {
        self.registry_field(0)
    }

    pub fn account_root_fields(&self) -> Result<[Field<N>; 3]> {
        Ok([self.registry_field(1)?, self.registry_field(2)?, self.registry_field(3)?])
    }

    fn registry_field(&self, index: u8) -> Result<Field<N>> {
        ensure!(N::CREDITS_ALIAS_FREEZE_HEIGHT.is_some(), "Aliases disabled");
        match self.finalize_store().get_value_confirmed(
            CREDITS_T_PROGRAM_ID.parse()?,
            "alias_root".parse()?,
            &count_key(index),
        )? {
            Some(Value::Plaintext(Plaintext::Literal(Literal::Field(root), _))) => Ok(root),
            _ => bail!("Alias registry is not frozen"),
        }
    }

    /// Rebuilds the public witness from the sealed registry. No signing secret is required.
    pub fn alias_witness(&self, owner: Address<N>) -> Result<(Field<N>, MerklePath<N, 32>)> {
        let (root, path, _) = self.account_witness(owner)?;
        Ok((root, path))
    }

    pub fn account_witness(&self, owner: Address<N>) -> Result<(Field<N>, MerklePath<N, 32>, MigrationProof)> {
        let stored = self.account_root()?;
        let (root, path, digest, strong) = self.alias_tree(Some(owner))?;
        ensure!(stored == root && self.account_root_fields()? == digest, "Alias registry root mismatch");
        Ok((root, path.context("Unregistered alias owner")?, strong.context("Missing migration proof")?))
    }

    // Storage iteration order is backend-dependent. The canonical key order is the owner's little-endian encoding.
    fn alias_tree(&self, owner: Option<Address<N>>) -> Result<FrozenRegistry<N>> {
        let entries = self.finalize_store().get_mapping_confirmed(CREDITS_T_PROGRAM_ID.parse()?, "aliases".parse()?)?;
        let mut pairs = Vec::with_capacity(entries.len());
        for (key, value) in entries {
            let (Plaintext::Literal(Literal::Address(address), _), Value::Plaintext(value)) = (key, value) else {
                bail!("Malformed account alias")
            };
            pairs.push((address.to_bytes_le()?, address, read_address(value)?));
        }
        pairs.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        let mut leaves = Vec::with_capacity(pairs.len());
        let mut index = None;
        if !pairs.is_empty() {
            let genesis = self.block_store().get_block_hash(0)?.context("Missing alias genesis")?;
            for (_, address, signer) in pairs {
                if owner == Some(address) {
                    index = Some(leaves.len());
                }
                leaves.push(match self.directory_entry(address)? {
                    Some(destination) => {
                        ensure!(destination.signing_identity() == signer, "Directory signer mismatch");
                        AliasRegistry::<N>::migration_leaf(genesis, address, signer, destination.sharing_digest())?
                    }
                    None => AliasRegistry::<N>::leaf(genesis, address, signer)?,
                });
            }
        }
        let tree = N::merkle_tree_psd::<32>(&leaves)?;
        let (digest, strong) = MigrationProof::build(&leaves, index)?;
        Ok((*tree.root(), index.map(|i| tree.prove(i, &leaves[i])).transpose()?, digest, strong))
    }

    /// Creates the native mappings at activation and seals the registry before the freeze block's transactions.
    pub(super) fn initialize_credits_t_mappings(&self, height: u32) -> Result<Vec<FinalizeOperation<N>>> {
        if N::CREDITS_ALIAS_FREEZE_HEIGHT == Some(height) {
            let (root, _, [a, b, c], _) = self.alias_tree(None)?;
            return [root, a, b, c]
                .into_iter()
                .enumerate()
                .map(|(index, field)| {
                    self.finalize_store().insert_key_value(
                        CREDITS_T_PROGRAM_ID.parse()?,
                        "alias_root".parse()?,
                        count_key(u8::try_from(index)?),
                        Value::from(Plaintext::from(Literal::Field(field))),
                    )
                })
                .collect();
        }
        if N::CREDITS_T_ACTIVATION_HEIGHT != Some(height) {
            return Ok(Vec::new());
        }
        let program = CREDITS_T_SCHEMA.parse::<Program<N>>()?;
        ensure!(
            self.block_store().get_latest_edition_for_program(program.id())?.is_none(),
            "Deployment occupies the native '{CREDITS_T_PROGRAM_ID}' namespace"
        );
        program
            .mappings()
            .values()
            .map(|mapping| self.finalize_store().initialize_mapping(*program.id(), *mapping.name()))
            .collect()
    }

    pub(super) fn ensure_builtin_limit(transactions: &Transactions<N>) -> Result<()> {
        ensure!(
            transactions.iter().filter(|tx| tx.is_builtin()).take(MAX_BUILTINS_PER_BLOCK + 1).count()
                <= MAX_BUILTINS_PER_BLOCK,
            "Exceeds native transaction limit"
        );
        Ok(())
    }

    /// A legacy execution and a private fee each bind their own signer to the retirement registry.
    fn check_retirement(&self, tx: &Transaction<N>, speculative: bool, height: u32) -> Result<()> {
        let Some(freeze) = N::CREDITS_ALIAS_FREEZE_HEIGHT else { return Ok(()) };
        let frozen = height > freeze;
        let check = |id: Field<N>| -> Result<()> {
            let program = CREDITS_T_PROGRAM_ID.parse()?;
            let mapping = "retired_signers".parse()?;
            let key = Plaintext::from(Literal::Field(id));
            let store = self.finalize_store();
            let retired = if speculative {
                store.get_value_speculative(program, mapping, &key)?
            } else {
                store.get_value_confirmed(program, mapping, &key)?
            };
            ensure!(retired.is_none(), "Retired legacy signer");
            Ok(())
        };
        let check_proof = |binding: Option<&LegacySigner<N>>, tcm, scm| -> Result<()> {
            if !frozen {
                ensure!(binding.is_none(), "Premature legacy signer proof");
                return Ok(());
            }
            let binding = binding.context("Missing legacy signer proof")?;
            check(binding.identity)?;
            binding.verify(tcm, scm)
        };
        if let Some(execution) = tx.execution() {
            if let Some(account) = execution.account() {
                ensure!(frozen, "Account executions inactive");
                account.verify_historical_inputs()?;
            } else {
                let root = execution.peek()?;
                check_proof(execution.legacy_signer(), *root.tcm(), *root.scm())?;
            }
        }
        if let Some(fee) = tx.fee_transition() {
            if fee.is_fee_private() {
                check_proof(fee.legacy_signer(), *fee.tcm(), *fee.scm())?;
            } else if frozen && fee.account().is_none() {
                check(LegacySigner::identity(fee.payer().context("Missing public payer")?)?)?;
            }
        }
        Ok(())
    }

    /// All ordinary record inputs, including fees, must respect an earlier protection.
    pub(super) fn ensure_records_unlocked(&self, tx: &Transaction<N>, speculative: bool, height: u32) -> Result<()> {
        if N::CREDITS_ALIAS_FREEZE_HEIGHT.is_none() || tx.is_builtin() {
            return Ok(());
        }
        self.check_retirement(tx, speculative, height)?;
        let store = self.finalize_store();
        for serial in tx.serial_numbers() {
            let key = Plaintext::from(Literal::Field(RecordOpening::<N>::lock(*serial)?));
            let program = CREDITS_T_PROGRAM_ID.parse()?;
            let name = "protected_records".parse()?;
            let value = if speculative {
                store.get_value_speculative(program, name, &key)?
            } else {
                store.get_value_confirmed(program, name, &key)?
            };
            ensure!(value.is_none(), "Cannot use a protected record without alias authorization");
        }
        Ok(())
    }

    /// Checks native calls against the current chain before the candidate enters block storage.
    pub(super) fn check_builtins_for_finalize(&self, height: u32, transactions: &Transactions<N>) -> Result<()> {
        Self::ensure_builtin_limit(transactions)?;
        let mut locks = std::collections::HashSet::new();
        for transaction in transactions.iter() {
            let transaction = transaction.transaction();
            Self::ensure_credits_t_namespace(transaction)?;
            self.ensure_records_unlocked(transaction, false, height)?;
            if !locks.is_empty() {
                for serial in transaction.serial_numbers() {
                    ensure!(!locks.contains(&RecordOpening::<N>::lock(*serial)?), "Record protected earlier in block");
                }
            }
            if let Transaction::Builtin(id, signed) = transaction {
                ensure!(
                    !self.block_store().contains_transaction_id(id)?,
                    "Built-in transaction '{id}' already exists in the ledger"
                );
                if let BuiltinAction::ProtectRecord { lock, .. } = signed.body.action {
                    locks.insert(lock);
                }
                self.check_builtin_at(transaction, signed, height)?;
            }
        }
        Ok(())
    }

    /// Checks that a signed native transaction can be included at the candidate height.
    pub(super) fn check_builtin_at(
        &self,
        transaction: &Transaction<N>,
        signed: &SignedBuiltin<N>,
        height: u32,
    ) -> Result<()> {
        Self::ensure_builtin_active(signed, height)?;
        if signed.record_transition().is_some() {
            self.check_transition_uniqueness(transaction)?;
        }
        let body = &signed.body;
        ensure!(body.network == N::ID, "Invalid built-in network");
        ensure!(self.block_store().get_block_hash(0)? == Some(body.genesis), "Invalid built-in genesis");
        ensure!(height < body.expires_at, "Built-in transaction expired at height {}", body.expires_at);
        ensure!(
            self.block_store().find_block_height_from_state_root(body.state_root)?.is_some_and(|h| h < height),
            "Built-in transaction references an unknown canonical state root"
        );
        ensure!(*transaction.id() == transaction.to_root()?, "Incorrect built-in transaction ID");
        ensure!(self.alias_authorized(signed, false)?, "Unauthorized account alias");
        Self::builtin_fee(signed)?;
        signed.verify()?;
        if matches!(signed.body.action, BuiltinAction::ExecuteAccount { .. }) {
            self.account_future(signed, height)?;
        }
        Ok(())
    }

    fn account_future(&self, signed: &SignedBuiltin<N>, height: u32) -> Result<console::program::Future<N>> {
        use console::program::Future;
        use snarkvm_ledger_block::AccountProgram;
        let request = signed.account_program()?;
        let BuiltinAddress::Legacy(owner) = signed.body.signer else { bail!("Expected a standard account") };
        ensure!(
            !self.restrictions.is_program_restricted(&request.program, height)
                && !self.restrictions.is_function_restricted(&request.program, &request.function, height)
                && !self.restrictions.arguments().contains_key(&Locator::new(request.program, request.function)),
            "Restricted program invocation"
        );
        let stack = self.process().get_stack(request.program)?;
        ensure!(
            !snarkvm_synthesizer_process::aleo_protocol_controls::is_built_in_program(&request.program)
                && stack.program().imports().is_empty()
                && (request.edition > 0 || stack.program().contains_constructor()),
            "Unsupported program or edition"
        );
        let consensus = N::CONSENSUS_VERSION(height)?;
        ensure!(
            snarkvm_synthesizer_process::minimum_cost_in_microcredits_v3(&stack, &request.function, Some(consensus))?
                <= AccountProgram::<N>::COMPUTE_BUDGET,
            "Program exceeds the account compute budget"
        );
        macro_rules! evaluate {
            ($process:expr, $network:path, $aleo:path) => {{
                let request = cast_ref!(&request as AccountProgram<$network>);
                let owner = cast_ref!(owner as Address<$network>);
                let stack = $process.get_stack(request.program)?;
                let future = try_vm_runtime(|| stack.evaluate_account::<$aleo>(request, *owner))
                    .map_err(|_| anyhow!("Invalid account execution"))??;
                Ok(cast_ref!(future as Future<N>).clone())
            }};
        }
        process!(self, evaluate)
    }

    // Admission reads confirmed state. Finalization must also see registrations earlier in this block.
    fn alias_authorized(&self, signed: &SignedBuiltin<N>, speculative: bool) -> Result<bool> {
        let BuiltinAddress::Legacy(owner) = signed.body.signer else { return Ok(true) };
        if N::CREDITS_ALIAS_FREEZE_HEIGHT.is_none() {
            return Ok(true);
        }
        let program = CREDITS_T_PROGRAM_ID.parse()?;
        let store = self.finalize_store();
        let lookup = |name: &str, key: &Plaintext<N>| -> Result<_> {
            if speculative {
                store.get_value_speculative(program, name.parse()?, key)
            } else {
                store.get_value_confirmed(program, name.parse()?, key)
            }
        };
        let owner_key = Plaintext::from(Literal::Address(owner));
        let paired = lookup("aliases", &owner_key)?;
        let published = || lookup("sharing_keys", &owner_key);
        Ok(match signed.body.action {
            BuiltinAction::MigrateAccount { replacement, sharing } => {
                paired.is_none()
                    && published()?.is_none()
                    && lookup("alias_signers", &t_key(&replacement))?.is_none()
                    && lookup("sharing_owners", &byte_array(&sharing))?.is_none()
            }
            BuiltinAction::ExecuteAccount { root, replacement, sharing, .. }
            | BuiltinAction::TransferRecords { root, replacement, sharing, .. }
            | BuiltinAction::TransferNotes { root, replacement, sharing, .. } => {
                if lookup("alias_root", &count_key(0))? != Some(Value::from(Plaintext::from(Literal::Field(root)))) {
                    return Ok(false);
                }
                if let Some(signer) = paired {
                    if signer != Value::from(t_key(&replacement)) || published()?.is_none() {
                        return Ok(false);
                    }
                } else if ZAddress::derive_account::<N>(replacement, sharing)? != owner {
                    return Ok(false);
                }
                if matches!(signed.body.action, BuiltinAction::ExecuteAccount { .. }) {
                    return Ok(true);
                }
                let notes = signed.notes()?;
                if !notes.input.is_zero()
                    && lookup("account_notes", &Plaintext::from(Literal::Field(notes.input)))?
                        != Some(Value::from(Plaintext::from(Literal::Boolean(Boolean::new(true)))))
                {
                    return Ok(false);
                }
                for output in &notes.outputs {
                    if lookup("account_notes", &Plaintext::from(Literal::Field(output.commitment)))?.is_some() {
                        return Ok(false);
                    }
                }
                true
            }
            BuiltinAction::PublishAccount { .. } => paired.is_none() && published()?.is_none(),
            BuiltinAction::TransferAccount { root: None, .. } => paired.is_none(),
            BuiltinAction::RegisterAlias { replacement } => {
                paired.is_none() && published()?.is_none() && lookup("alias_signers", &t_key(&replacement))?.is_none()
            }
            BuiltinAction::ProtectRecord { replacement, lock, .. } => {
                paired == Some(Value::from(t_key(&replacement)))
                    && lookup("protected_records", &Plaintext::from(Literal::Field(lock)))?.is_none()
            }
            BuiltinAction::TransferPrivateMigrated { replacement, root, seal, .. }
            | BuiltinAction::TransferPrivateAlias { replacement, root, seal, .. } => {
                let serial = signed
                    .record_transition()
                    .and_then(|t| t.serial_numbers().next())
                    .context("Missing record input")?;
                let key = Plaintext::from(Literal::Field(RecordOpening::<N>::lock(*serial)?));
                paired == Some(Value::from(t_key(&replacement)))
                    && lookup("alias_root", &count_key(0))? == Some(Value::from(Plaintext::from(Literal::Field(root))))
                    && lookup("protected_records", &key)? == Some(Value::from(Plaintext::from(Literal::Field(seal))))
            }
            BuiltinAction::TransferAccount { replacement, root: Some(root), .. }
            | BuiltinAction::TransferAlias { replacement, root, .. } => {
                paired == Some(Value::from(t_key(&replacement)))
                    && lookup("alias_root", &count_key(0))? == Some(Value::from(Plaintext::from(Literal::Field(root))))
            }
            _ => paired.is_none() && published()?.is_none(),
        })
    }

    /// Returns the checked native fee for a signed intent.
    pub(super) fn builtin_fee(signed: &SignedBuiltin<N>) -> Result<u64> {
        let body = &signed.body;
        ensure!(body.base_fee >= body.minimum_base_fee()?, "Insufficient base fee for built-in transaction");
        body.total_fee()
    }

    fn builtin_balance(&self, program: ProgramID<N>, account: Identifier<N>, key: &Plaintext<N>) -> Result<u64> {
        match self.finalize_store().get_value_speculative(program, account, key)? {
            None => Ok(0),
            Some(Value::Plaintext(Plaintext::Literal(Literal::U64(balance), _))) => Ok(*balance),
            Some(_) => bail!("Invalid built-in balance in '{program}/{account}'"),
        }
    }

    fn ensure_builtin_active(signed: &SignedBuiltin<N>, height: u32) -> Result<()> {
        ensure!(
            N::CREDITS_T_ACTIVATION_HEIGHT.is_some_and(|activation| height >= activation),
            "Native transparent credits are inactive at height {height}"
        );
        match signed.body.action {
            BuiltinAction::Transfer { .. } => (),
            BuiltinAction::MigrateAccount { .. } | BuiltinAction::RegisterAlias { .. } => {
                ensure!(N::CREDITS_ALIAS_FREEZE_HEIGHT.is_some_and(|h| height < h), "Alias registration closed")
            }
            BuiltinAction::ProtectRecord { .. } => {
                ensure!(N::CREDITS_ALIAS_FREEZE_HEIGHT.is_some(), "Aliases disabled")
            }
            BuiltinAction::ExecuteAccount { .. }
            | BuiltinAction::TransferRecords { .. }
            | BuiltinAction::TransferNotes { .. }
            | BuiltinAction::PublishAccount { .. }
            | BuiltinAction::TransferAccount { .. }
            | BuiltinAction::TransferPrivateMigrated { .. }
            | BuiltinAction::TransferPrivateAlias { .. }
            | BuiltinAction::TransferAlias { .. } => {
                ensure!(N::CREDITS_ALIAS_FREEZE_HEIGHT.is_some_and(|h| height > h), "Alias tree has not frozen")
            }
            BuiltinAction::BondLegacy { .. }
            | BuiltinAction::UnbondLegacy { .. }
            | BuiltinAction::ClaimLegacy { .. } => {
                ensure!(
                    legacy_delegation_active::<N>(height),
                    "Legacy delegation to transparent validators is inactive at height {height}"
                );
                ensure!(
                    !matches!(signed.body.action, BuiltinAction::BondLegacy { .. })
                        || matches!(signed.body.signer, BuiltinAddress::Legacy(_)),
                    "Legacy delegation requires a legacy fee payer"
                );
            }
            _ => {
                ensure!(
                    N::CREDITS_T_STAKING_HEIGHT.is_some_and(|activation| height >= activation),
                    "Native staking is inactive at height {height}"
                );
                ensure!(
                    matches!(signed.body.signer, BuiltinAddress::Transparent(_)),
                    "Native staking requires a transparent fee payer"
                );
            }
        }
        Ok(())
    }

    pub(super) fn builtin_rejection_reason(signed: &SignedBuiltin<N>) -> Result<RejectedReason<N>> {
        Ok(RejectedReason::VM(
            Some((ProgramID::from_str(CREDITS_T_PROGRAM_ID)?, 0)),
            Some(signed.body.function_name()?.parse()?),
        ))
    }

    /// Debits the fee and runs the action in a separate checkpoint within the block's atomic scope.
    pub(super) fn finalize_builtin(
        &self,
        signed: &SignedBuiltin<N>,
        state: FinalizeGlobalState,
    ) -> Result<BuiltinOutcome<N>> {
        let height = state.block_height();
        Self::ensure_builtin_active(signed, height)?;

        let body = &signed.body;
        if !self.alias_authorized(signed, true)? {
            return Ok(BuiltinOutcome::Unauthorized);
        }
        let invocation = if matches!(body.action, BuiltinAction::ExecuteAccount { .. }) {
            let Ok(future) = self.account_future(signed, height) else { return Ok(BuiltinOutcome::Unauthorized) };
            Some((self.process().get_stack(future.program_id())?, future, body.intent_field()?))
        } else {
            None
        };
        let account = Identifier::from_str("account")?;
        let payer_key = body.signer.mapping_key()?;
        let payer_balance = self.builtin_balance(ProgramID::credits(), account, &payer_key)?;
        let Some(balance_after_fee) = payer_balance.checked_sub(Self::builtin_fee(signed)?) else {
            return Ok(BuiltinOutcome::UnpayableFee);
        };

        let store = self.finalize_store();
        ensure!(store.is_atomic_in_progress(), "Native finalization requires an atomic block scope");
        let fee_operation = store.update_key_value(
            ProgramID::credits(),
            account,
            payer_key.clone(),
            Value::from(amount_value(balance_after_fee)),
        )?;

        store.atomic_checkpoint();
        let action = match &body.action {
            BuiltinAction::ProtectRecord { lock, seal, .. } => store
                .insert_key_value(
                    CREDITS_T_PROGRAM_ID.parse()?,
                    "protected_records".parse()?,
                    Plaintext::from(Literal::Field(*lock)),
                    Value::from(Plaintext::from(Literal::Field(*seal))),
                )
                .map(|op| Some(vec![op])),
            BuiltinAction::TransferPrivateMigrated { .. } | BuiltinAction::TransferPrivateAlias { .. } => {
                let serial = signed
                    .record_transition()
                    .and_then(|t| t.serial_numbers().next())
                    .context("Missing record serial")?;
                let key = Plaintext::from(Literal::Field(RecordOpening::<N>::lock(*serial)?));
                store
                    .remove_key_value(CREDITS_T_PROGRAM_ID.parse()?, "protected_records".parse()?, &key)
                    .and_then(|op| Ok(Some(vec![op.context("Missing protected record")?])))
            }
            BuiltinAction::ExecuteAccount { .. } => invocation
                .context("Missing account invocation")
                .map(|(stack, future, intent)| stack.finalize_account(state, store, &future, intent).ok()),
            BuiltinAction::TransferRecords { .. } | BuiltinAction::TransferNotes { .. } => {
                self.finalize_notes(payer_key, signed, balance_after_fee)
            }
            BuiltinAction::MigrateAccount { .. } | BuiltinAction::PublishAccount { .. } => {
                self.finalize_directory(payer_key, signed).map(Some)
            }
            BuiltinAction::TransferAccount { recipient, amount, .. } => self.finalize_builtin_transfer(
                payer_key,
                &BuiltinAddress::Legacy(*recipient),
                account,
                balance_after_fee,
                *amount,
            ),
            BuiltinAction::RegisterAlias { replacement } => {
                self.finalize_registration(payer_key, replacement).map(Some)
            }
            BuiltinAction::Transfer { recipient, amount } | BuiltinAction::TransferAlias { recipient, amount, .. } => {
                self.finalize_builtin_transfer(payer_key, recipient, account, balance_after_fee, *amount)
            }
            action => StakingFinalize::new(store, height).and_then(|mut staking| {
                Ok(staking.apply(body.signer, action, balance_after_fee)?.then_some(staking.operations))
            }),
        };
        match action {
            Ok(Some(action_operations)) => {
                store.clear_latest_checkpoint();
                let mut operations = Vec::with_capacity(1 + action_operations.len());
                operations.push(fee_operation);
                operations.extend(action_operations);
                Ok(BuiltinOutcome::Accepted(operations))
            }
            Ok(None) => {
                store.atomic_rewind();
                Ok(BuiltinOutcome::Rejected(fee_operation))
            }
            Err(error) => {
                store.atomic_rewind();
                Err(error)
            }
        }
    }

    fn finalize_notes(
        &self,
        owner: Plaintext<N>,
        signed: &SignedBuiltin<N>,
        balance: u64,
    ) -> Result<Option<Vec<FinalizeOperation<N>>>> {
        let notes = signed.notes()?;
        let Some(updated) = balance.checked_sub(notes.deposit).and_then(|b| b.checked_add(notes.withdrawal)) else {
            return Ok(None);
        };
        let store = self.finalize_store();
        let program = CREDITS_T_PROGRAM_ID.parse()?;
        let mapping = "account_notes".parse()?;
        let mut ops = Vec::with_capacity(4);
        if notes.deposit > 0 || notes.withdrawal > 0 {
            ops.push(store.update_key_value(
                ProgramID::credits(),
                "account".parse()?,
                owner,
                Value::from(amount_value(updated)),
            )?);
        }
        let state = |active| Value::from(Plaintext::from(Literal::Boolean(Boolean::new(active))));
        if !notes.input.is_zero() {
            // Retain spent commitments so that no subsequent deposit can recreate an old input.
            ops.push(store.update_key_value(
                program,
                mapping,
                Plaintext::from(Literal::Field(notes.input)),
                state(false),
            )?);
        }
        for output in &notes.outputs {
            ops.push(store.insert_key_value(
                program,
                mapping,
                Plaintext::from(Literal::Field(output.commitment)),
                state(true),
            )?);
        }
        Ok(Some(ops))
    }

    fn finalize_directory(&self, owner: Plaintext<N>, signed: &SignedBuiltin<N>) -> Result<Vec<FinalizeOperation<N>>> {
        let program = CREDITS_T_PROGRAM_ID.parse()?;
        let destination = signed.account_destination()?;
        let store = self.finalize_store();
        let mut operations = if let BuiltinAction::MigrateAccount { replacement, sharing } = signed.body.action {
            let mut ops = self.finalize_registration(owner.clone(), &replacement)?;
            ops.push(store.insert_key_value(
                program,
                "sharing_owners".parse()?,
                byte_array(&sharing),
                Value::from(owner.clone()),
            )?);
            ops
        } else {
            vec![self.retire_signer(&owner)?]
        };
        let value = Value::from(byte_array(&destination.to_bytes_le()?));
        operations.push(store.insert_key_value(program, "sharing_keys".parse()?, owner, value)?);
        Ok(operations)
    }

    fn retire_signer(&self, owner: &Plaintext<N>) -> Result<FinalizeOperation<N>> {
        let Plaintext::Literal(Literal::Address(address), _) = owner else { bail!("Expected account owner") };
        self.finalize_store().insert_key_value(
            CREDITS_T_PROGRAM_ID.parse()?,
            "retired_signers".parse()?,
            Plaintext::from(Literal::Field(LegacySigner::identity(*address)?)),
            Value::from(Literal::Boolean(Boolean::new(true))),
        )
    }

    fn finalize_registration(&self, owner: Plaintext<N>, replacement: &TAddress) -> Result<Vec<FinalizeOperation<N>>> {
        let program = CREDITS_T_PROGRAM_ID.parse()?;
        let store = self.finalize_store();
        let key = t_key(replacement);
        Ok(vec![
            self.retire_signer(&owner)?,
            store.insert_key_value(program, "aliases".parse()?, owner.clone(), Value::from(key.clone()))?,
            store.insert_key_value(program, "alias_signers".parse()?, key, Value::from(owner))?,
        ])
    }

    fn finalize_builtin_transfer(
        &self,
        payer_key: Plaintext<N>,
        recipient: &BuiltinAddress<N>,
        account: Identifier<N>,
        balance_after_fee: u64,
        amount: u64,
    ) -> Result<Option<Vec<FinalizeOperation<N>>>> {
        let Some(debit) = balance_after_fee.checked_sub(amount) else {
            return Ok(None);
        };
        let recipient_key = recipient.mapping_key()?;
        if payer_key == recipient_key {
            return Ok(Some(Vec::new()));
        }
        let recipient_balance = self.builtin_balance(ProgramID::credits(), account, &recipient_key)?;
        let Some(credit) = recipient_balance.checked_add(amount) else {
            return Ok(None);
        };
        let store = self.finalize_store();
        Ok(Some(vec![
            store.update_key_value(ProgramID::credits(), account, payer_key, Value::from(amount_value(debit)))?,
            store.update_key_value(ProgramID::credits(), account, recipient_key, Value::from(amount_value(credit)))?,
        ]))
    }
}

fn legacy_delegation_active<N: Network>(height: u32) -> bool {
    N::CREDITS_T_LEGACY_DELEGATION_HEIGHT.is_some_and(|activation| height >= activation)
}

fn t_key<N: Network>(address: &TAddress) -> Plaintext<N> {
    transparent_staker_key(*address)
}

fn amount_value<N: Network>(amount: u64) -> Plaintext<N> {
    Plaintext::from(Literal::U64(U64::new(amount)))
}

fn count_key<N: Network>(index: u8) -> Plaintext<N> {
    Plaintext::from(Literal::U8(U8::new(index)))
}

fn byte_array<N: Network>(bytes: &[u8]) -> Plaintext<N> {
    Plaintext::Array(bytes.iter().map(|&b| Plaintext::from(Literal::U8(U8::new(b)))).collect(), Default::default())
}

fn read_bytes<N: Network, const LEN: usize>(value: Plaintext<N>) -> Result<[u8; LEN]> {
    let Plaintext::Array(bytes, _) = value else { bail!("Invalid native byte array") };
    ensure!(bytes.len() == LEN, "Invalid native byte array length");
    let mut result = [0; LEN];
    for (target, byte) in result.iter_mut().zip_eq(bytes) {
        let Plaintext::Literal(Literal::U8(value), _) = byte else { bail!("Expected native byte") };
        *target = *value;
    }
    Ok(result)
}

fn read_address<N: Network>(value: Plaintext<N>) -> Result<TAddress> {
    TAddress::try_from(read_bytes::<N, { TAddress::SIZE_IN_BYTES }>(value)?)
}

const MIN_BOND_CALL: u64 = 1_000_000;
const UNBONDING_DELAY: u32 = 360;
const COMMITTEE_COUNT: u8 = 0;

#[derive(Clone, Copy)]
struct NativeBond {
    validator: TAddress,
    amount: u64,
}

#[derive(Clone, Copy)]
struct NativeUnbond {
    amount: u64,
    maturity: u32,
}

#[derive(Clone, Copy)]
struct NativeValidator {
    is_open: bool,
    commission: u8,
}

/// Records ordered finalize operations inside a transparent staking action.
struct StakingFinalize<'a, N: Network, F: FinalizeStorage<N>> {
    store: &'a FinalizeStore<N, F>,
    program: ProgramID<N>,
    height: u32,
    operations: Vec<FinalizeOperation<N>>,
}

/// A missing precondition declines the action while storage and decoding errors propagate.
macro_rules! stake_value {
    ($value:expr) => {
        match $value {
            Some(value) => value,
            None => return Ok(false),
        }
    };
}

impl<'a, N: Network, F: FinalizeStorage<N>> StakingFinalize<'a, N, F> {
    fn new(store: &'a FinalizeStore<N, F>, height: u32) -> Result<Self> {
        Ok(Self { store, program: CREDITS_T_PROGRAM_ID.parse()?, height, operations: Vec::new() })
    }

    fn apply(&mut self, signer: BuiltinAddress<N>, action: &BuiltinAction<N>, balance_after_fee: u64) -> Result<bool> {
        use BuiltinAction::*;
        use BuiltinAddress::{Legacy, Transparent};

        match (*action, signer) {
            (BondValidator { withdrawal, amount, commission }, Transparent(signer)) => {
                self.bond_validator(signer, withdrawal, amount, commission, balance_after_fee)
            }
            (BondPublic { validator, withdrawal, amount }, Transparent(signer)) => {
                self.bond_public(signer, validator, withdrawal, amount, balance_after_fee)
            }
            (UnbondPublic { staker, amount }, Transparent(_)) => {
                self.unbond_public(signer, Transparent(staker), amount)
            }
            (ClaimUnbondPublic { staker }, Transparent(_)) => self.claim_unbond_public(Transparent(staker)),
            (SetValidatorState { is_open }, Transparent(signer)) => self.set_validator_state(signer, is_open),
            (BondLegacy { validator, withdrawal, amount }, Legacy(staker)) => {
                self.bond_legacy(staker, validator, withdrawal, amount, balance_after_fee)
            }
            (UnbondLegacy { staker, amount }, _) => self.unbond_public(signer, Legacy(staker), amount),
            (ClaimLegacy { staker }, _) => self.claim_unbond_public(Legacy(staker)),
            _ => bail!("Invalid signer or action for native staking"),
        }
    }

    fn bond_validator(
        &mut self,
        validator: TAddress,
        withdrawal: TAddress,
        amount: u64,
        commission: u8,
        balance_after_fee: u64,
    ) -> Result<bool> {
        if !(validator.is_ml_dsa_65() || validator.is_p521())
            || validator == withdrawal
            || amount < MIN_BOND_CALL
            || commission > 100
        {
            return Ok(false);
        }
        let key = t_key(&validator);
        let current_withdrawal = self.withdrawal(&key)?.unwrap_or(withdrawal);
        if current_withdrawal != withdrawal {
            return Ok(false);
        }
        let committee_state = self.validator(&key)?;
        let state = committee_state.unwrap_or(NativeValidator { is_open: true, commission });
        if state.commission != commission {
            return Ok(false);
        }
        let bond = self.bond(&key)?.unwrap_or(NativeBond { validator, amount: 0 });
        if bond.validator != validator {
            return Ok(false);
        }
        let bonded = stake_value!(bond.amount.checked_add(amount));
        let delegated = stake_value!(self.amount("delegated", &key)?.unwrap_or_default().checked_add(amount));
        if delegated < MIN_VALIDATOR_STAKE {
            return Ok(false);
        }
        let balance = stake_value!(balance_after_fee.checked_sub(amount));

        if committee_state.is_none() {
            let legacy_committee = self.store.get_mapping_speculative(ProgramID::credits(), "committee".parse()?)?;
            let count = self.count(self.program, &count_key(COMMITTEE_COUNT))?;
            let limit = consensus_config_value!(N, MAX_CERTIFICATES, self.height)
                .context("Missing committee size limit")? as usize;
            let next_count = stake_value!(count.checked_add(1));
            if !self.aliases_available(&[validator])?
                || amount < MIN_VALIDATOR_SELF_STAKE
                || (next_count as usize).saturating_add(legacy_committee.len()) > limit
                || self.unbond(&key)?.is_some()
            {
                return Ok(false);
            }
            self.write("withdraw", &key, t_key(&withdrawal))?;
            self.write_count(COMMITTEE_COUNT, next_count)?;
        }
        self.write_validator(&key, state)?;
        self.write("delegated", &key, amount_value(delegated))?;
        self.write_bond(&key, NativeBond { validator, amount: bonded })?;
        self.write_at(
            ProgramID::credits(),
            "account",
            &Plaintext::from(Literal::Transparent(validator)),
            amount_value(balance),
        )?;
        Ok(true)
    }

    fn bond_public(
        &mut self,
        staker: TAddress,
        validator: TAddress,
        withdrawal: TAddress,
        amount: u64,
        balance_after_fee: u64,
    ) -> Result<bool> {
        if staker == validator || amount < MIN_BOND_CALL || !(validator.is_ml_dsa_65() || validator.is_p521()) {
            return Ok(false);
        }
        let staker_key = t_key(&staker);
        let validator_key = t_key(&validator);
        if self.withdrawal(&staker_key)?.is_some_and(|existing| existing != withdrawal) {
            return Ok(false);
        }
        let old_bond = self.bond(&staker_key)?;
        if old_bond.is_none() {
            if !self.aliases_available(&[staker, validator])? {
                return Ok(false);
            }
            self.write("withdraw", &staker_key, t_key(&withdrawal))?;
            if self.validator(&validator_key)?.is_some_and(|state| !state.is_open) {
                return Ok(false);
            }
            let next_count = stake_value!(self.next_delegator_count()?);
            self.write_count(TRANSPARENT_DELEGATOR_COUNT_KEY, next_count)?;
        }

        let bond = old_bond.unwrap_or(NativeBond { validator, amount: 0 });
        if bond.validator != validator {
            return Ok(false);
        }
        let bonded = stake_value!(bond.amount.checked_add(amount));
        if bonded < MIN_DELEGATOR_STAKE {
            return Ok(false);
        }
        let balance = stake_value!(balance_after_fee.checked_sub(amount));
        let delegated = stake_value!(self.amount("delegated", &validator_key)?.unwrap_or_default().checked_add(amount));
        if self.unbond(&validator_key)?.is_some() {
            return Ok(false);
        }
        self.write_bond(&staker_key, NativeBond { validator, amount: bonded })?;
        self.write_at(
            ProgramID::credits(),
            "account",
            &Plaintext::from(Literal::Transparent(staker)),
            amount_value(balance),
        )?;
        self.write("delegated", &validator_key, amount_value(delegated))?;
        Ok(true)
    }

    fn bond_legacy(
        &mut self,
        staker: Address<N>,
        validator: TAddress,
        withdrawal: BuiltinAddress<N>,
        amount: u64,
        balance_after_fee: u64,
    ) -> Result<bool> {
        if amount < MIN_BOND_CALL {
            return Ok(false);
        }
        let validator_key = t_key(&validator);
        let validator_state = stake_value!(self.validator(&validator_key)?);
        if self.unbond(&validator_key)?.is_some() {
            return Ok(false);
        }
        let owner = BuiltinAddress::Legacy(staker);
        let account = owner.mapping_key()?;
        for mapping in ["bonded", "unbonding", "withdraw"] {
            if self.store.contains_key_speculative(ProgramID::credits(), mapping.parse()?, &account)? {
                return Ok(false);
            }
        }
        let staker_key = mixed_staker_key(owner)?;
        if self.withdrawal_for_staker(&staker_key, owner)?.is_some_and(|existing| existing != withdrawal) {
            return Ok(false);
        }
        let old_bond = self.bond(&staker_key)?;
        let bond = old_bond.unwrap_or(NativeBond { validator, amount: 0 });
        if bond.validator != validator {
            return Ok(false);
        }
        let bonded = stake_value!(bond.amount.checked_add(amount));
        if bonded < MIN_DELEGATOR_STAKE {
            return Ok(false);
        }
        let balance = stake_value!(balance_after_fee.checked_sub(amount));
        let delegated = stake_value!(self.amount("delegated", &validator_key)?);
        let delegated = stake_value!(delegated.checked_add(amount));

        if old_bond.is_none() {
            if !validator_state.is_open || transparent_stake_aliases(self.store)?.contains_key(&staker) {
                return Ok(false);
            }
            let next_count = stake_value!(self.next_delegator_count()?);
            self.write("withdraw", &staker_key, mixed_staker_key(withdrawal)?)?;
            self.write_count(TRANSPARENT_DELEGATOR_COUNT_KEY, next_count)?;
        }
        self.write_bond(&staker_key, NativeBond { validator, amount: bonded })?;
        self.write_at(ProgramID::credits(), "account", &account, amount_value(balance))?;
        self.write("delegated", &validator_key, amount_value(delegated))?;
        Ok(true)
    }

    fn unbond_public(&mut self, caller: BuiltinAddress<N>, staker: BuiltinAddress<N>, requested: u64) -> Result<bool> {
        let maturity = stake_value!(self.height.checked_add(UNBONDING_DELAY));
        let staker_key = mixed_staker_key(staker)?;
        let bond = stake_value!(self.bond(&staker_key)?);
        let withdrawal = stake_value!(self.withdrawal_for_staker(&staker_key, staker)?);
        let validator_key = t_key(&bond.validator);
        let forced = self.withdrawal(&validator_key)?.map(BuiltinAddress::Transparent) == Some(caller);
        if !forced && caller != withdrawal {
            return Ok(false);
        }

        if staker != BuiltinAddress::Transparent(bond.validator) {
            let remaining = stake_value!(bond.amount.checked_sub(requested));
            let remove_bond = forced || remaining < MIN_DELEGATOR_STAKE;
            let amount = if remove_bond { bond.amount } else { requested };
            let pending = self.unbond(&staker_key)?.map_or(0, |unbond| unbond.amount);
            let pending = stake_value!(pending.checked_add(amount));
            self.write_unbond(&staker_key, NativeUnbond { amount: pending, maturity })?;
            let delegated = stake_value!(self.amount("delegated", &validator_key)?);
            let delegated = stake_value!(delegated.checked_sub(amount));
            self.write("delegated", &validator_key, amount_value(delegated))?;
            if remove_bond {
                self.remove("bonded", &staker_key)?;
                let count = self.count(self.program, &count_key(TRANSPARENT_DELEGATOR_COUNT_KEY))?;
                self.write_count(TRANSPARENT_DELEGATOR_COUNT_KEY, stake_value!(count.checked_sub(1)))?;
            } else {
                self.write_bond(&staker_key, NativeBond { amount: remaining, ..bond })?;
            }
            if delegated >= MIN_VALIDATOR_STAKE || self.validator(&validator_key)?.is_none() {
                return Ok(true);
            }
        }

        self.unbond_validator(bond.validator, &validator_key, requested, maturity)
    }

    fn unbond_validator(
        &mut self,
        validator: TAddress,
        validator_key: &Plaintext<N>,
        requested: u64,
        maturity: u32,
    ) -> Result<bool> {
        stake_value!(self.validator(validator_key)?);
        let bond = stake_value!(self.bond(validator_key)?);
        ensure!(bond.validator == validator, "Invalid transparent validator self-bond");
        let delegated = stake_value!(self.amount("delegated", validator_key)?);

        if delegated >= MIN_VALIDATOR_STAKE {
            let new_delegated = stake_value!(delegated.checked_sub(requested));
            let new_bond = stake_value!(bond.amount.checked_sub(requested));
            if new_delegated >= MIN_VALIDATOR_STAKE && new_bond >= MIN_VALIDATOR_SELF_STAKE {
                let pending = self.unbond(validator_key)?.map_or(0, |unbond| unbond.amount);
                let pending = stake_value!(pending.checked_add(requested));
                self.write_unbond(validator_key, NativeUnbond { amount: pending, maturity })?;
                self.write("delegated", validator_key, amount_value(new_delegated))?;
                self.write_bond(validator_key, NativeBond { amount: new_bond, ..bond })?;
                return Ok(true);
            }
        }

        self.remove("committee", validator_key)?;
        let count = self.count(self.program, &count_key(COMMITTEE_COUNT))?;
        self.write_count(COMMITTEE_COUNT, stake_value!(count.checked_sub(1)))?;
        self.write("delegated", validator_key, amount_value(stake_value!(delegated.checked_sub(bond.amount))))?;
        self.remove("bonded", validator_key)?;
        let pending = self.unbond(validator_key)?.map_or(0, |unbond| unbond.amount);
        let pending = stake_value!(pending.checked_add(bond.amount));
        self.write_unbond(validator_key, NativeUnbond { amount: pending, maturity })?;
        Ok(true)
    }

    fn claim_unbond_public(&mut self, staker: BuiltinAddress<N>) -> Result<bool> {
        let staker_key = mixed_staker_key(staker)?;
        let unbond = stake_value!(self.unbond(&staker_key)?);
        if self.height < unbond.maturity {
            return Ok(false);
        }
        let withdrawal = stake_value!(self.withdrawal_for_staker(&staker_key, staker)?);
        let withdrawal_key = withdrawal.mapping_key()?;
        let balance = self.amount_at(ProgramID::credits(), "account", &withdrawal_key)?.unwrap_or_default();
        let balance = stake_value!(balance.checked_add(unbond.amount));
        self.write_at(ProgramID::credits(), "account", &withdrawal_key, amount_value(balance))?;
        self.remove("unbonding", &staker_key)?;
        if self.bond(&staker_key)?.is_none() {
            self.remove("withdraw", &staker_key)?;
        }
        Ok(true)
    }

    fn set_validator_state(&mut self, validator: TAddress, is_open: bool) -> Result<bool> {
        let key = t_key(&validator);
        let state = stake_value!(self.validator(&key)?);
        self.write_validator(&key, NativeValidator { is_open, ..state })?;
        Ok(true)
    }

    fn aliases_available(&self, addresses: &[TAddress]) -> Result<bool> {
        let mut aliases = transparent_stake_aliases(self.store)?;
        for address in addresses {
            let alias = Committee::<N>::t_member_alias(address)?;
            if aliases.insert(alias, *address).is_some_and(|existing| existing != *address)
                || legacy_stake_contains_alias(self.store, &alias)?
                || (legacy_delegation_active::<N>(self.height) && mixed_legacy_stake_exists(self.store, alias)?)
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn plaintext(&self, program: ProgramID<N>, mapping: &str, key: &Plaintext<N>) -> Result<Option<Plaintext<N>>> {
        match self.store.get_value_speculative(program, mapping.parse()?, key)? {
            None => Ok(None),
            Some(Value::Plaintext(value)) => Ok(Some(value)),
            Some(_) => bail!("Invalid plaintext value in '{program}/{mapping}'"),
        }
    }

    fn amount(&self, mapping: &str, key: &Plaintext<N>) -> Result<Option<u64>> {
        self.amount_at(self.program, mapping, key)
    }

    fn amount_at(&self, program: ProgramID<N>, mapping: &str, key: &Plaintext<N>) -> Result<Option<u64>> {
        match self.plaintext(program, mapping, key)? {
            None => Ok(None),
            Some(Plaintext::Literal(Literal::U64(amount), _)) => Ok(Some(*amount)),
            Some(_) => bail!("Invalid staking amount in '{program}/{mapping}'"),
        }
    }

    fn count(&self, program: ProgramID<N>, key: &Plaintext<N>) -> Result<u32> {
        match self.plaintext(program, "metadata", key)? {
            None => Ok(0),
            Some(Plaintext::Literal(Literal::U32(count), _)) => Ok(*count),
            Some(_) => bail!("Invalid staking count in '{program}/metadata'"),
        }
    }

    fn next_delegator_count(&self) -> Result<Option<u32>> {
        let legacy_count = self.count(ProgramID::credits(), &LEGACY_DELEGATOR_COUNT_KEY.parse()?)?;
        let count = self.count(self.program, &count_key(TRANSPARENT_DELEGATOR_COUNT_KEY))?;
        Ok(count.checked_add(1).filter(|count| legacy_count.saturating_add(*count) <= MAX_DELEGATORS))
    }

    fn withdrawal(&self, key: &Plaintext<N>) -> Result<Option<TAddress>> {
        self.plaintext(self.program, "withdraw", key)?.map(read_address).transpose()
    }

    fn withdrawal_for_staker(
        &self,
        key: &Plaintext<N>,
        staker: BuiltinAddress<N>,
    ) -> Result<Option<BuiltinAddress<N>>> {
        match staker {
            BuiltinAddress::Legacy(_) => {
                self.plaintext(self.program, "withdraw", key)?.as_ref().map(mixed_staker_address).transpose()
            }
            BuiltinAddress::Transparent(_) => Ok(self.withdrawal(key)?.map(BuiltinAddress::Transparent)),
        }
    }

    fn pair(
        &self,
        mapping: &str,
        key: &Plaintext<N>,
        [first, second]: [&str; 2],
    ) -> Result<Option<(Plaintext<N>, Plaintext<N>)>> {
        let fields = match self.plaintext(self.program, mapping, key)? {
            None => return Ok(None),
            Some(Plaintext::Struct(fields, _)) => fields,
            Some(_) => bail!("Invalid staking struct in '{}/{mapping}'", self.program),
        };
        ensure!(fields.len() == 2, "Invalid staking struct fields in '{}/{mapping}'", self.program);
        let mut fields = fields.into_iter();
        let lower = fields.next().context("Missing first staking field")?;
        let upper = fields.next().context("Missing second staking field")?;
        ensure!(
            lower.0 == first.parse::<Identifier<N>>()? && upper.0 == second.parse::<Identifier<N>>()?,
            "Invalid staking struct layout in '{}/{mapping}'",
            self.program
        );
        Ok(Some((lower.1, upper.1)))
    }

    fn bond(&self, key: &Plaintext<N>) -> Result<Option<NativeBond>> {
        match self.pair("bonded", key, ["validator", "microcredits"])? {
            None => Ok(None),
            Some((validator, Plaintext::Literal(Literal::U64(amount), _))) => {
                Ok(Some(NativeBond { validator: read_address(validator)?, amount: *amount }))
            }
            Some(_) => bail!("Invalid transparent bond state"),
        }
    }

    fn unbond(&self, key: &Plaintext<N>) -> Result<Option<NativeUnbond>> {
        match self.pair("unbonding", key, ["microcredits", "height"])? {
            None => Ok(None),
            Some((Plaintext::Literal(Literal::U64(amount), _), Plaintext::Literal(Literal::U32(height), _))) => {
                Ok(Some(NativeUnbond { amount: *amount, maturity: *height }))
            }
            Some(_) => bail!("Invalid transparent unbonding state"),
        }
    }

    fn validator(&self, key: &Plaintext<N>) -> Result<Option<NativeValidator>> {
        match self.pair("committee", key, ["is_open", "commission"])? {
            None => Ok(None),
            Some((Plaintext::Literal(Literal::Boolean(open), _), Plaintext::Literal(Literal::U8(commission), _))) => {
                Ok(Some(NativeValidator { is_open: *open, commission: *commission }))
            }
            Some(_) => bail!("Invalid transparent committee state"),
        }
    }

    fn write(&mut self, mapping: &str, key: &Plaintext<N>, value: Plaintext<N>) -> Result<()> {
        self.write_at(self.program, mapping, key, value)
    }

    fn write_at(
        &mut self,
        program: ProgramID<N>,
        mapping: &str,
        key: &Plaintext<N>,
        value: Plaintext<N>,
    ) -> Result<()> {
        let operation = self.store.update_key_value(program, mapping.parse()?, key.clone(), Value::from(value))?;
        self.operations.push(operation);
        Ok(())
    }

    fn remove(&mut self, mapping: &str, key: &Plaintext<N>) -> Result<()> {
        let operation = self
            .store
            .remove_key_value(self.program, mapping.parse()?, key)?
            .with_context(|| format!("Missing staking entry in '{}/{mapping}'", self.program))?;
        self.operations.push(operation);
        Ok(())
    }

    fn write_pair(&mut self, mapping: &str, key: &Plaintext<N>, fields: [(&str, Plaintext<N>); 2]) -> Result<()> {
        let fields = fields.into_iter().map(|(name, value)| Ok((name.parse()?, value))).collect::<Result<_>>()?;
        self.write(mapping, key, Plaintext::Struct(fields, OnceLock::new()))
    }

    fn write_count(&mut self, index: u8, count: u32) -> Result<()> {
        self.write("metadata", &count_key(index), Plaintext::from(Literal::U32(U32::new(count))))
    }

    fn write_bond(&mut self, key: &Plaintext<N>, bond: NativeBond) -> Result<()> {
        self.write_pair("bonded", key, [
            ("validator", t_key(&bond.validator)),
            ("microcredits", amount_value(bond.amount)),
        ])
    }

    fn write_unbond(&mut self, key: &Plaintext<N>, unbond: NativeUnbond) -> Result<()> {
        self.write_pair("unbonding", key, [
            ("microcredits", amount_value(unbond.amount)),
            ("height", Plaintext::from(Literal::U32(U32::new(unbond.maturity)))),
        ])
    }

    fn write_validator(&mut self, key: &Plaintext<N>, state: NativeValidator) -> Result<()> {
        self.write_pair("committee", key, [
            ("is_open", Plaintext::from(Literal::Boolean(Boolean::new(state.is_open)))),
            ("commission", Plaintext::from(Literal::U8(U8::new(state.commission)))),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::test_helpers::{CurrentNetwork, LedgerType};
    use console::account::{MlDsa65SigningKey, P521SigningKey, p521_builtin_public_key};
    use snarkvm_ledger_block::BuiltinBody;
    use snarkvm_ledger_store::{StorageMode, atomic_batch_scope, helpers::memory::ConsensusMemory};

    type TestVm = VM<CurrentNetwork, ConsensusMemory<CurrentNetwork>>;
    type TestStake<'a> = StakingFinalize<
        'a,
        CurrentNetwork,
        <ConsensusMemory<CurrentNetwork> as ConsensusStorage<CurrentNetwork>>::FinalizeStorage,
    >;

    enum TestSigner {
        MlDsa(Box<MlDsa65SigningKey>),
        P521(Box<P521SigningKey>),
        Legacy(PrivateKey<CurrentNetwork>),
    }

    impl TestSigner {
        fn ml_dsa(seed: u8) -> Self {
            Self::MlDsa(Box::new(MlDsa65SigningKey::from_seed(&[seed; 32])))
        }

        fn p521(scalar: u8) -> Result<Self> {
            let mut key = [0; 66];
            key[65] = scalar;
            Ok(Self::P521(Box::new(P521SigningKey::from_slice(&key)?)))
        }

        fn legacy(seed: u64) -> Result<Self> {
            Ok(Self::Legacy(PrivateKey::new(&mut TestRng::fixed(seed))?))
        }

        fn address(&self) -> Result<TAddress> {
            match self {
                Self::MlDsa(key) => TAddress::from_ml_dsa_65_public_key(&key.public_key()),
                Self::P521(key) => TAddress::from_p521_public_key(&p521_builtin_public_key(key)),
                Self::Legacy(_) => bail!("Expected a transparent test signer"),
            }
        }

        fn legacy_address(&self) -> Result<Address<CurrentNetwork>> {
            match self {
                Self::Legacy(key) => Address::try_from(key),
                _ => bail!("Expected a legacy test signer"),
            }
        }

        fn builtin_address(&self) -> Result<BuiltinAddress<CurrentNetwork>> {
            match self {
                Self::Legacy(_) => Ok(BuiltinAddress::Legacy(self.legacy_address()?)),
                _ => Ok(BuiltinAddress::Transparent(self.address()?)),
            }
        }

        fn sign(&self, height: u32, action: BuiltinAction<CurrentNetwork>) -> Result<SignedBuiltin<CurrentNetwork>> {
            let mut body = BuiltinBody {
                network: CurrentNetwork::ID,
                genesis: Default::default(),
                state_root: Default::default(),
                expires_at: height + 1,
                base_fee: 0,
                priority_fee: 7,
                salt: [0; 32],
                signer: self.builtin_address()?,
                action,
            };
            body.base_fee = body.minimum_base_fee()?;
            match self {
                Self::MlDsa(key) => SignedBuiltin::sign_ml_dsa_65(body, key),
                Self::P521(key) => SignedBuiltin::sign_p521(body, key),
                Self::Legacy(key) => SignedBuiltin::sign_legacy(body, key, &mut TestRng::fixed(height.into())),
            }
        }
    }

    fn staking_vm() -> Result<(TestVm, u32)> {
        let vm = TestVm::from(ConsensusStore::open(StorageMode::new_test(None))?)?;
        let transfers = CurrentNetwork::CREDITS_T_ACTIVATION_HEIGHT.context("Missing development transfer height")?;
        let staking = CurrentNetwork::CREDITS_T_STAKING_HEIGHT.context("Missing development staking height")?;
        assert_eq!(vm.initialize_credits_t_mappings(transfers)?.len(), 14);
        Ok((vm, staking))
    }

    fn fund(vm: &TestVm, signer: &TestSigner) -> Result<()> {
        set_balance(vm, signer.builtin_address()?, 2 * MIN_VALIDATOR_STAKE)
    }

    fn set_balance(vm: &TestVm, address: BuiltinAddress<CurrentNetwork>, amount: u64) -> Result<()> {
        let key = address.mapping_key()?;
        vm.finalize_store().update_key_value(
            ProgramID::credits(),
            "account".parse()?,
            key,
            Value::from(amount_value(amount)),
        )?;
        Ok(())
    }

    fn balance(vm: &TestVm, address: BuiltinAddress<CurrentNetwork>) -> Result<u64> {
        let key = address.mapping_key()?;
        vm.builtin_balance(ProgramID::credits(), "account".parse()?, &key)
    }

    fn execute(
        vm: &TestVm,
        height: u32,
        signer: &TestSigner,
        action: BuiltinAction<CurrentNetwork>,
    ) -> Result<(u64, BuiltinOutcome<CurrentNetwork>)> {
        let signed = signer.sign(height, action)?;
        signed.verify()?;
        let outcome = atomic_batch_scope!(vm.finalize_store(), {
            let outcome = vm.finalize_builtin(&signed, crate::vm::test_helpers::sample_finalize_state(height))?;
            match &outcome {
                BuiltinOutcome::UnpayableFee | BuiltinOutcome::Unauthorized => (),
                BuiltinOutcome::Accepted(operations) => {
                    let transaction = Transaction::from_builtin(signed.clone())?;
                    ConfirmedTransaction::accepted_builtin(0, transaction, operations.clone())?;
                }
                BuiltinOutcome::Rejected(operation) => {
                    let transaction = Transaction::from_builtin(signed.clone())?;
                    ConfirmedTransaction::rejected_builtin(0, transaction, vec![*operation])?;
                }
            }
            Ok(outcome)
        })?;
        Ok((signed.body.total_fee()?, outcome))
    }

    fn accept(
        vm: &TestVm,
        height: u32,
        signer: &TestSigner,
        action: BuiltinAction<CurrentNetwork>,
    ) -> Result<Vec<FinalizeOperation<CurrentNetwork>>> {
        match execute(vm, height, signer, action)?.1 {
            BuiltinOutcome::Accepted(operations) => Ok(operations),
            _ => bail!("Expected accepted built-in staking action"),
        }
    }

    fn decline(vm: &TestVm, height: u32, signer: &TestSigner, action: BuiltinAction<CurrentNetwork>) -> Result<()> {
        let payer = signer.builtin_address()?;
        let old = balance(vm, payer)?;
        let (fee, outcome) = execute(vm, height, signer, action)?;
        assert!(matches!(outcome, BuiltinOutcome::Rejected(FinalizeOperation::UpdateKeyValue(..))));
        assert_eq!(balance(vm, payer)?, old - fee);
        Ok(())
    }

    fn legacy_delegation_vm() -> Result<(TestVm, u32, TestSigner, TestSigner)> {
        let (vm, _) = staking_vm()?;
        let height = CurrentNetwork::CREDITS_T_LEGACY_DELEGATION_HEIGHT.context("Missing legacy delegation height")?;
        let validator = TestSigner::p521(41)?;
        let validator_withdrawal = TestSigner::ml_dsa(41);
        for signer in [&validator, &validator_withdrawal] {
            fund(&vm, signer)?;
        }
        Ok((vm, height, validator, validator_withdrawal))
    }

    fn register(vm: &TestVm, height: u32, validator: &TestSigner, withdrawal: &TestSigner, amount: u64) -> Result<()> {
        accept(vm, height, validator, BuiltinAction::BondValidator {
            amount,
            withdrawal: withdrawal.address()?,
            commission: 12,
        })?;
        Ok(())
    }

    #[test]
    fn test_legacy_delegation_activation_and_registration() -> Result<()> {
        let (vm, height, validator, validator_withdrawal) = legacy_delegation_vm()?;
        let staker = TestSigner::legacy(401)?;
        fund(&vm, &staker)?;
        let owner = staker.builtin_address()?;
        let staker_key = mixed_staker_key(owner)?;
        let validator_address = validator.address()?;
        let validator_key = t_key(&validator_address);
        let state = TestStake::new(vm.finalize_store(), height)?;
        let deposit =
            BuiltinAction::BondLegacy { validator: validator_address, withdrawal: owner, amount: MIN_DELEGATOR_STAKE };

        assert_eq!(height, 1200);
        let opening_balance = balance(&vm, owner)?;
        assert!(execute(&vm, height - 1, &staker, deposit).is_err());
        assert_eq!(balance(&vm, owner)?, opening_balance);
        decline(&vm, height, &staker, deposit)?;
        assert!(state.withdrawal_for_staker(&staker_key, owner)?.is_none());
        assert!(state.amount("delegated", &validator_key)?.is_none());

        register(&vm, height, &validator, &validator_withdrawal, MIN_VALIDATOR_STAKE)?;
        let opening_balance = balance(&vm, owner)?;
        let (fee, outcome) = execute(&vm, height, &staker, deposit)?;
        assert!(matches!(outcome, BuiltinOutcome::Accepted(operations) if operations.len() == 6));
        assert_eq!(balance(&vm, owner)?, opening_balance - fee - MIN_DELEGATOR_STAKE);
        assert!(state.amount_at(ProgramID::credits(), "account", &staker_key)?.is_none());
        assert_eq!(state.bond(&staker_key)?.context("Missing legacy bond")?.validator, validator_address);
        assert_eq!(state.bond(&staker_key)?.context("Missing legacy bond")?.amount, MIN_DELEGATOR_STAKE);
        assert_eq!(state.amount("delegated", &validator_key)?, Some(MIN_VALIDATOR_STAKE + MIN_DELEGATOR_STAKE));
        assert_eq!(state.count(state.program, &count_key(TRANSPARENT_DELEGATOR_COUNT_KEY))?, 1);
        assert_eq!(state.withdrawal_for_staker(&staker_key, owner)?, Some(owner));
        Ok(())
    }

    #[test]
    fn test_legacy_delegation_ordinary_exits_and_legacy_payout() -> Result<()> {
        let (vm, height, validator, validator_withdrawal) = legacy_delegation_vm()?;
        register(&vm, height, &validator, &validator_withdrawal, MIN_VALIDATOR_STAKE)?;
        let staker = TestSigner::legacy(402)?;
        let recipient = TestSigner::legacy(403)?;
        let claimer = TestSigner::p521(42)?;
        for signer in [&staker, &recipient, &claimer] {
            fund(&vm, signer)?;
        }
        let owner = staker.builtin_address()?;
        let destination = recipient.builtin_address()?;
        let staker_key = mixed_staker_key(owner)?;
        let staker_address = staker.legacy_address()?;
        let state = TestStake::new(vm.finalize_store(), height)?;
        let deposit = BuiltinAction::BondLegacy {
            validator: validator.address()?,
            withdrawal: destination,
            amount: 2 * MIN_DELEGATOR_STAKE,
        };
        accept(&vm, height, &staker, deposit)?;

        let partial = BuiltinAction::UnbondLegacy { staker: staker_address, amount: MIN_DELEGATOR_STAKE };
        decline(&vm, height, &staker, partial)?;
        decline(&vm, height, &recipient, BuiltinAction::UnbondLegacy { staker: staker_address, amount: u64::MAX })?;
        assert!(state.unbond(&staker_key)?.is_none());
        accept(&vm, height, &recipient, partial)?;
        assert_eq!(state.bond(&staker_key)?.context("Missing residual bond")?.amount, MIN_DELEGATOR_STAKE);
        let claim = BuiltinAction::ClaimLegacy { staker: staker_address };
        let payout_height = height + UNBONDING_DELAY;
        decline(&vm, payout_height - 1, &claimer, claim)?;
        let opening = balance(&vm, destination)?;
        let staker_balance = balance(&vm, owner)?;
        accept(&vm, payout_height, &claimer, claim)?;
        assert_eq!(balance(&vm, destination)?, opening + MIN_DELEGATOR_STAKE);
        assert_eq!(balance(&vm, owner)?, staker_balance);
        assert_eq!(state.withdrawal_for_staker(&staker_key, owner)?, Some(destination));
        decline(&vm, payout_height, &claimer, claim)?;
        assert_eq!(balance(&vm, destination)?, opening + MIN_DELEGATOR_STAKE);

        accept(&vm, payout_height, &recipient, BuiltinAction::UnbondLegacy { staker: staker_address, amount: 1 })?;
        assert!(state.bond(&staker_key)?.is_none());
        assert_eq!(state.unbond(&staker_key)?.context("Missing final unbond")?.amount, MIN_DELEGATOR_STAKE);
        assert_eq!(state.count(state.program, &count_key(TRANSPARENT_DELEGATOR_COUNT_KEY))?, 0);
        decline(&vm, payout_height, &staker, BuiltinAction::BondLegacy {
            validator: validator.address()?,
            withdrawal: claimer.builtin_address()?,
            amount: MIN_DELEGATOR_STAKE,
        })?;
        let opening = balance(&vm, destination)?;
        accept(&vm, payout_height + UNBONDING_DELAY, &claimer, claim)?;
        assert_eq!(balance(&vm, destination)?, opening + MIN_DELEGATOR_STAKE);
        assert!(state.withdrawal_for_staker(&staker_key, owner)?.is_none());
        Ok(())
    }

    #[test]
    fn test_legacy_delegation_forced_exit_and_transparent_payout() -> Result<()> {
        let (vm, height, validator, validator_withdrawal) = legacy_delegation_vm()?;
        let staker = TestSigner::legacy(404)?;
        let transparent_staker = TestSigner::p521(43)?;
        let recipient = TestSigner::ml_dsa(42).builtin_address()?;
        let validator_address = validator.address()?;
        for signer in [&staker, &transparent_staker] {
            fund(&vm, signer)?;
        }
        accept(&vm, height, &transparent_staker, BuiltinAction::BondPublic {
            validator: validator_address,
            withdrawal: transparent_staker.address()?,
            amount: 2 * MIN_DELEGATOR_STAKE,
        })?;
        let self_bond = MIN_VALIDATOR_STAKE - 2 * MIN_DELEGATOR_STAKE;
        register(&vm, height, &validator, &validator_withdrawal, self_bond)?;
        accept(&vm, height, &staker, BuiltinAction::BondLegacy {
            validator: validator_address,
            withdrawal: recipient,
            amount: MIN_DELEGATOR_STAKE,
        })?;
        accept(&vm, height, &validator_withdrawal, BuiltinAction::UnbondPublic {
            staker: validator_address,
            amount: MIN_BOND_CALL,
        })?;

        let mut state = TestStake::new(vm.finalize_store(), height)?;
        let owner = staker.builtin_address()?;
        let staker_key = mixed_staker_key(owner)?;
        let validator_key = t_key(&validator_address);
        assert!(state.validator(&validator_key)?.is_some());
        let exit = BuiltinAction::UnbondLegacy { staker: staker.legacy_address()?, amount: 0 };
        decline(&vm, height, &validator, exit)?;
        let validator_pending = state.unbond(&validator_key)?.context("Missing partial validator unbond")?;
        state.write_unbond(&validator_key, NativeUnbond { amount: u64::MAX, ..validator_pending })?;
        decline(&vm, height + 1, &validator_withdrawal, exit)?;
        assert!(state.validator(&validator_key)?.is_some());
        assert_eq!(state.bond(&staker_key)?.context("Missing legacy bond")?.amount, MIN_DELEGATOR_STAKE);
        assert!(state.unbond(&staker_key)?.is_none());
        assert_eq!(
            state.amount("delegated", &validator_key)?,
            Some(MIN_VALIDATOR_STAKE + MIN_DELEGATOR_STAKE - MIN_BOND_CALL)
        );
        assert_eq!(state.count(state.program, &count_key(TRANSPARENT_DELEGATOR_COUNT_KEY))?, 2);
        assert_eq!(state.count(state.program, &count_key(COMMITTEE_COUNT))?, 1);
        state.write_unbond(&validator_key, validator_pending)?;
        assert_eq!(accept(&vm, height + 1, &validator_withdrawal, exit)?.len(), 10);
        assert!(state.bond(&staker_key)?.is_none());
        assert!(state.validator(&validator_key)?.is_none());
        assert_eq!(state.amount("delegated", &validator_key)?, Some(2 * MIN_DELEGATOR_STAKE));
        assert_eq!(state.count(state.program, &count_key(COMMITTEE_COUNT))?, 0);
        assert_eq!(state.count(state.program, &count_key(TRANSPARENT_DELEGATOR_COUNT_KEY))?, 1);
        let pending = state.unbond(&validator_key)?.context("Missing validator exit")?;
        assert_eq!(pending.amount, self_bond);
        assert_eq!(pending.maturity, height + 1 + UNBONDING_DELAY);
        let claim = BuiltinAction::ClaimLegacy { staker: staker.legacy_address()? };
        let payer_balance = balance(&vm, owner)?;
        let (fee, outcome) = execute(&vm, pending.maturity, &staker, claim)?;
        assert!(matches!(outcome, BuiltinOutcome::Accepted(operations) if operations.len() == 4));
        assert_eq!(balance(&vm, recipient)?, MIN_DELEGATOR_STAKE);
        assert_eq!(balance(&vm, owner)?, payer_balance - fee);
        decline(&vm, pending.maturity + 1, &staker, claim)?;
        assert_eq!(balance(&vm, recipient)?, MIN_DELEGATOR_STAKE);
        Ok(())
    }

    #[test]
    fn test_legacy_delegation_conflicting_positions_and_aliases() -> Result<()> {
        let (vm, height, validator, validator_withdrawal) = legacy_delegation_vm()?;
        register(&vm, height, &validator, &validator_withdrawal, MIN_VALIDATOR_STAKE)?;
        let staker = TestSigner::legacy(405)?;
        fund(&vm, &staker)?;
        let owner = staker.builtin_address()?;
        let key = mixed_staker_key(owner)?;
        let old_key = Plaintext::from(Literal::Address(staker.legacy_address()?));
        let mut state = TestStake::new(vm.finalize_store(), height)?;
        let validator_address = validator.address()?;
        let deposit =
            BuiltinAction::BondLegacy { validator: validator_address, withdrawal: owner, amount: MIN_DELEGATOR_STAKE };
        let credits = ProgramID::credits();
        let store = vm.finalize_store();
        for mapping in ["bonded", "unbonding", "withdraw"] {
            let mapping = mapping.parse()?;
            store.update_key_value(credits, mapping, old_key.clone(), Value::from(old_key.clone()))?;
            decline(&vm, height, &staker, deposit)?;
            assert!(state.bond(&key)?.is_none());
            assert!(state.withdrawal_for_staker(&key, owner)?.is_none());
            store.remove_key_value(credits, mapping, &old_key)?;
        }

        let alias = BuiltinAddress::Legacy(Committee::<CurrentNetwork>::t_member_alias(&validator_address)?);
        assert!(!state.apply(alias, &deposit, 2 * MIN_VALIDATOR_STAKE)?);
        assert!(state.operations.is_empty());
        let newcomer = TestSigner::p521(44)?;
        fund(&vm, &newcomer)?;
        let newcomer_alias = BuiltinAddress::Legacy(Committee::<CurrentNetwork>::t_member_alias(&newcomer.address()?)?);
        state.write("withdraw", &mixed_staker_key(newcomer_alias)?, mixed_staker_key(owner)?)?;
        decline(&vm, height, &newcomer, BuiltinAction::BondPublic {
            validator: validator_address,
            withdrawal: newcomer.address()?,
            amount: MIN_DELEGATOR_STAKE,
        })?;
        assert!(state.bond(&t_key(&newcomer.address()?))?.is_none());
        accept(&vm, height, &staker, deposit)?;
        Ok(())
    }

    #[test]
    fn test_legacy_delegation_minimums_and_shared_cap() -> Result<()> {
        let (vm, height, validator, validator_withdrawal) = legacy_delegation_vm()?;
        register(&vm, height, &validator, &validator_withdrawal, MIN_VALIDATOR_STAKE)?;
        let staker = TestSigner::legacy(406)?;
        let newcomer = TestSigner::legacy(407)?;
        for signer in [&staker, &newcomer] {
            fund(&vm, signer)?;
        }
        let owner = staker.builtin_address()?;
        let key = mixed_staker_key(owner)?;
        let state = TestStake::new(vm.finalize_store(), height)?;
        let validator_address = validator.address()?;
        let deposit =
            |withdrawal, amount| BuiltinAction::BondLegacy { validator: validator_address, withdrawal, amount };
        decline(&vm, height, &staker, deposit(owner, MIN_DELEGATOR_STAKE - 1))?;
        decline(&vm, height, &staker, deposit(owner, 2 * MIN_VALIDATOR_STAKE))?;
        assert!(state.withdrawal_for_staker(&key, owner)?.is_none());

        vm.finalize_store().update_key_value(
            ProgramID::credits(),
            "metadata".parse()?,
            LEGACY_DELEGATOR_COUNT_KEY.parse()?,
            Value::from(Literal::U32(U32::new(MAX_DELEGATORS - 1))),
        )?;
        accept(&vm, height, &staker, deposit(owner, MIN_DELEGATOR_STAKE))?;
        let newcomer_address = newcomer.builtin_address()?;
        decline(&vm, height, &newcomer, deposit(newcomer_address, MIN_DELEGATOR_STAKE))?;
        accept(&vm, height, &validator, BuiltinAction::SetValidatorState { is_open: false })?;
        decline(&vm, height, &staker, deposit(owner, MIN_BOND_CALL - 1))?;
        decline(&vm, height, &staker, deposit(newcomer_address, MIN_BOND_CALL))?;
        accept(&vm, height, &staker, deposit(owner, MIN_BOND_CALL))?;
        assert_eq!(state.bond(&key)?.context("Missing topped-up bond")?.amount, MIN_DELEGATOR_STAKE + MIN_BOND_CALL);
        assert_eq!(state.count(state.program, &count_key(TRANSPARENT_DELEGATOR_COUNT_KEY))?, 1);

        accept(&vm, height, &staker, BuiltinAction::UnbondLegacy {
            staker: staker.legacy_address()?,
            amount: MIN_DELEGATOR_STAKE + MIN_BOND_CALL,
        })?;
        decline(&vm, height, &newcomer, deposit(newcomer_address, MIN_DELEGATOR_STAKE))?;
        assert!(state.withdrawal_for_staker(&mixed_staker_key(newcomer_address)?, newcomer_address)?.is_none());
        Ok(())
    }

    #[test]
    fn test_legacy_delegation_fee_checkpoint_and_claim_overflow() -> Result<()> {
        let (vm, height, validator, validator_withdrawal) = legacy_delegation_vm()?;
        register(&vm, height, &validator, &validator_withdrawal, MIN_VALIDATOR_STAKE)?;
        let staker = TestSigner::legacy(408)?;
        let claimer = TestSigner::legacy(409)?;
        let owner = staker.builtin_address()?;
        let destination = claimer.builtin_address()?;
        let staker_key = mixed_staker_key(owner)?;
        let state = TestStake::new(vm.finalize_store(), height)?;
        let staker_address = staker.legacy_address()?;
        let deposit = BuiltinAction::BondLegacy {
            validator: validator.address()?,
            withdrawal: destination,
            amount: MIN_DELEGATOR_STAKE,
        };
        assert!(matches!(execute(&vm, height, &staker, deposit)?.1, BuiltinOutcome::UnpayableFee));
        assert!(state.withdrawal_for_staker(&staker_key, owner)?.is_none());
        fund(&vm, &staker)?;
        fund(&vm, &claimer)?;
        accept(&vm, height, &staker, deposit)?;
        accept(&vm, height, &claimer, BuiltinAction::UnbondLegacy {
            staker: staker_address,
            amount: MIN_DELEGATOR_STAKE,
        })?;

        let claim = BuiltinAction::ClaimLegacy { staker: staker_address };
        let maturity = height + UNBONDING_DELAY;
        set_balance(&vm, destination, u64::MAX)?;
        decline(&vm, maturity, &claimer, claim)?;
        assert_eq!(state.unbond(&staker_key)?.context("Missing pending withdrawal")?.amount, MIN_DELEGATOR_STAKE);
        assert_eq!(state.withdrawal_for_staker(&staker_key, owner)?, Some(destination));
        let payer_opening = 2 * MIN_VALIDATOR_STAKE;
        set_balance(&vm, destination, payer_opening)?;
        let (fee, outcome) = execute(&vm, maturity, &claimer, claim)?;
        assert!(matches!(outcome, BuiltinOutcome::Accepted(operations) if operations.len() == 4));
        assert_eq!(balance(&vm, destination)?, payer_opening - fee + MIN_DELEGATOR_STAKE);
        assert!(state.unbond(&staker_key)?.is_none());
        assert!(state.withdrawal_for_staker(&staker_key, owner)?.is_none());
        Ok(())
    }

    #[test]
    fn test_credits_t_schema_activation() -> Result<()> {
        type TestVm = VM<CurrentNetwork, LedgerType>;
        let Some(height) = CurrentNetwork::CREDITS_T_ACTIVATION_HEIGHT else {
            assert!(TestVm::credits_t_program_at(u32::MAX)?.is_none());
            return Ok(());
        };
        assert!(TestVm::credits_t_program_at(height - 1)?.is_none());
        let program = TestVm::credits_t_program_at(height)?.context("Missing native schema")?;
        assert_eq!(program.id().to_string(), CREDITS_T_PROGRAM_ID);
        assert_eq!(program.mappings().keys().map(ToString::to_string).collect::<Vec<_>>(), [
            "bonded",
            "unbonding",
            "committee",
            "delegated",
            "withdraw",
            "metadata",
            "pool",
            "aliases",
            "alias_signers",
            "alias_root",
            "protected_records",
            "sharing_keys",
            "sharing_owners",
            "retired_signers",
            "account_notes",
        ]);
        let address_type: console::program::PlaintextType<CurrentNetwork> =
            format!("[u8; {}u32]", TAddress::SIZE_IN_BYTES).parse()?;
        for name in ["bonded", "unbonding", "committee", "delegated", "withdraw"] {
            assert_eq!(program.get_mapping(&name.parse()?)?.key().plaintext_type(), &address_type);
        }
        assert_eq!(program.get_mapping(&"withdraw".parse()?)?.value().plaintext_type(), &address_type);
        let validator = Identifier::<CurrentNetwork>::from_str("validator")?;
        assert_eq!(program.get_struct(&"bond_state".parse()?)?.members().get(&validator), Some(&address_type));
        assert_eq!(program, Program::from_str(&program.to_string())?);
        Ok(())
    }

    fn run_account_finalize(
        vm: &TestVm,
        program: &Program<CurrentNetwork>,
        name: &str,
        height: u32,
        inputs: Vec<Value<CurrentNetwork>>,
    ) -> Result<()> {
        use crate::vm::test_helpers::sample_finalize_state;
        use snarkvm_synthesizer_process::FinalizeRegisters;
        use snarkvm_synthesizer_program::RegistersTrait;

        let name = name.parse()?;
        let stack = vm.process().get_stack(program.id())?;
        let logic = program.get_function_ref(&name)?.finalize_logic().context("Missing finalize")?;
        let mut registers =
            FinalizeRegisters::new(sample_finalize_state(height), None, name, stack.get_finalize_types(&name)?, None);
        ensure!(logic.inputs().len() == inputs.len(), "Unexpected finalize inputs");
        for (input, value) in logic.inputs().iter().zip_eq(inputs) {
            registers.store(&*stack, input.register(), value)?;
        }
        for command in logic.commands() {
            command.finalize(&*stack, vm.finalize_store(), &mut registers)?;
        }
        Ok(())
    }

    #[test]
    fn test_alias_registration_blocks_legacy_debits_only() -> Result<()> {
        let Some(height) = CurrentNetwork::CREDITS_T_ACTIVATION_HEIGHT else { return Ok(()) };
        let (vm, _) = staking_vm()?;
        let owner = TestSigner::legacy(290)?;
        let other = TestSigner::legacy(291)?;
        let new = TestSigner::ml_dsa(91);
        let old = owner.builtin_address()?;
        let peer = other.builtin_address()?;
        set_balance(&vm, old, 100)?;
        set_balance(&vm, peer, 50)?;
        let credits = Program::credits()?;
        let debit = |from: BuiltinAddress<CurrentNetwork>, to: BuiltinAddress<CurrentNetwork>| {
            run_account_finalize(&vm, &credits, "transfer_public", height, vec![
                Value::from(from.mapping_key()?),
                Value::from(to.mapping_key()?),
                Value::from(amount_value(5)),
            ])
        };
        debit(old, peer)?;
        vm.finalize_registration(old.mapping_key()?, &new.address()?)?;
        assert!(debit(old, peer).is_err());
        assert!(
            run_account_finalize(&vm, &credits, "fee_public", height, vec![
                Value::from(old.mapping_key()?),
                Value::from(amount_value(1))
            ])
            .is_err()
        );
        assert_eq!(balance(&vm, old)?, 95);
        debit(peer, old)?;
        assert_eq!(balance(&vm, old)?, 100);
        assert_eq!(balance(&vm, peer)?, 50);
        Ok(())
    }

    #[test]
    fn test_native_address_legacy_and_transparent() -> Result<()> {
        use crate::vm::test_helpers::{CurrentAleo, sample_finalize_state};
        use console::program::LiteralType;
        use snarkvm_synthesizer_program::StackTrait;

        let (vm, height) = staking_vm()?;
        let old = TestSigner::legacy(107)?.legacy_address()?;
        let legacy = Literal::<CurrentNetwork>::from_str(&old.to_string())?;
        assert_eq!(legacy.to_bytes_le()?, [vec![0, 0], old.to_bytes_le()?].concat());
        assert_eq!(legacy.to_type(), LiteralType::Address);
        // The companion Leo compiler emits this program for the native_accounts example.
        let program = Program::from_str(
            r"
            program native_accounts.aleo;

            mapping saved:
                key as address.public;
                value as u64.public;

            function same_account:
                input r0 as address.public;
                input r1 as address.public;
                is.eq r0 r1 into r2;
                output r2 as boolean.private;

            function is_destination:
                input r0 as address.public;
                is.eq r0 aleo1q95me3zykv46z2nnvhvzsdgve94cvga8x0e6kcsxfmvqrpzkf37sfttyfjq7mnkcy3ztyatl77288j5smh9l33c3k6jp62z9fuhdhcxrgeav7v into r1;
                output r1 as boolean.private;

            view balance_of:
                input r0 as address.public;
                get.or_use saved[r0] 0u64 into r1;
                output r1 as u64.public;

            constructor:
                assert.eq edition 0u16;

        ",
        )?;
        vm.process().lock().add_program(&program)?;
        let stack = vm.process().get_stack(program.id())?;
        vm.finalize_store().initialize_mapping(*program.id(), "saved".parse()?)?;
        let mut rng = TestRng::fixed(109);
        let caller = PrivateKey::new(&mut rng)?;
        let destination = "aleo1q95me3zykv46z2nnvhvzsdgve94cvga8x0e6kcsxfmvqrpzkf37sfttyfjq7mnkcy3ztyatl77288j5smh9l33c3k6jp62z9fuhdhcxrgeav7v".parse::<Value<CurrentNetwork>>()?;
        for (input, expected) in [(destination, true), (Value::from(legacy.clone()), false)] {
            let auth = vm.process().authorize::<CurrentAleo, _>(
                &caller,
                program.id(),
                "is_destination",
                [input].into_iter(),
                &mut rng,
            )?;
            let response = vm.process().evaluate::<CurrentAleo>(auth)?;
            assert_eq!(response.outputs(), &[Value::from(Literal::Boolean(Boolean::new(expected)))]);
        }
        for signer in [TestSigner::p521(4)?, TestSigner::ml_dsa(108)] {
            let short = signer.address()?;
            let native = Literal::<CurrentNetwork>::from_str(&short.to_string())?;
            assert_eq!(native.to_type(), LiteralType::Address);
            assert_eq!(native.to_string(), short.to_string());
            assert_eq!(native.to_bytes_le()?, [vec![18, 0], short.to_bytes_le()?].concat());
            assert_eq!(Literal::from_bytes_le(&native.to_bytes_le()?)?, native);
            assert_eq!(Literal::from_bits_le(native.variant(), &native.to_bits_le())?, native);
            assert_eq!(Literal::from_bits_be(native.variant(), &native.to_bits_be())?, native);
            assert!(native.cast(LiteralType::Group).is_err());
            assert!(native.cast_lossy(LiteralType::Field).is_err());
            let mut invalid = native.to_bytes_le()?;
            invalid[2] = 0;
            assert!(Literal::<CurrentNetwork>::from_bytes_le(&invalid).is_err());
            let key = Plaintext::from(native.clone());
            let value = Value::from(key.clone());
            assert_eq!(Value::from_str(&short.to_string())?, value);
            assert_eq!(Value::from_bytes_le(&value.to_bytes_le()?)?, value);
            for (other, equal) in [(native.clone(), true), (legacy.clone(), false)] {
                let args = [value.clone(), Value::from(other)];
                let auth = vm.process().authorize::<CurrentAleo, _>(
                    &caller,
                    program.id(),
                    "same_account",
                    args.iter(),
                    &mut rng,
                )?;
                // A deployment with the legacy layout cannot acquire a different key from a caller's inputs.
                assert!(vm.process().execute::<CurrentAleo, _>(auth.replicate(), &mut rng).is_err());
                assert!(!stack.contains_proving_key(&"same_account".parse()?));
                let response = vm.process().evaluate::<CurrentAleo>(auth)?;
                assert_eq!(response.outputs(), &[Value::from(Literal::Boolean(Boolean::new(equal)))]);
            }
            let amount = Value::from(amount_value(27));
            vm.finalize_store().update_key_value(
                *program.id(),
                "saved".parse()?,
                signer.builtin_address()?.mapping_key()?,
                amount.clone(),
            )?;
            let read = |height| {
                stack.evaluate_view(sample_finalize_state(height), vm.finalize_store(), &"balance_of".parse()?, vec![
                    value.clone(),
                ])
            };
            assert!(read(0).is_err());
            assert_eq!(read(height)?, vec![amount]);
        }
        Ok(())
    }

    #[test]
    fn test_account_address_leo() -> Result<()> {
        use crate::vm::test_helpers::CurrentAleo;

        let (vm, height) = staking_vm()?;
        // Leo 4.5.0 output for a tagged account adapter.
        let program = Program::from_str(
            r"
            program account_reader.aleo;

            function same_account:
                input r0 as [u8; 65u32].public;
                input r1 as [u8; 65u32].public;
                is.eq r0 r1 into r2;
                output r2 as boolean.private;

            function check_balance:
                input r0 as [u8; 65u32].public;
                input r1 as u64.public;
                async check_balance r0 r1 into r2;
                output r2 as account_reader.aleo/check_balance.future;

            finalize check_balance:
                input r0 as [u8; 65u32].public;
                input r1 as u64.public;
                get.or_use.dynamic 'credits' 'aleo' 'account'[r0] 0u64 into r2 as u64;
                assert.eq r2 r1;

            constructor:
                assert.eq edition 0u16;

        ",
        )?;
        vm.process().lock().add_program(&program)?;
        let legacy = TestSigner::legacy(91)?;
        let old = legacy.builtin_address()?;
        let maya = TestSigner::ml_dsa(92);
        let new = maya.builtin_address()?;
        let long = console::account::ZAddress::new(maya.address()?, [0x11; 1184])?;
        let projected = long.to_string().parse::<BuiltinAddress<CurrentNetwork>>()?;
        let mut rng = TestRng::fixed(99);
        let caller = PrivateKey::new(&mut rng)?;
        for (other, expected) in [(projected, true), (old, false)] {
            let args = [Value::from(new.to_tagged_plaintext()?), Value::from(other.to_tagged_plaintext()?)];
            let auth = vm.process().authorize::<CurrentAleo, _>(
                &caller,
                program.id(),
                "same_account",
                args.iter(),
                &mut rng,
            )?;
            let result = vm.process().evaluate::<CurrentAleo>(auth)?;
            assert_eq!(result.outputs(), &[Value::from(Literal::Boolean(Boolean::new(expected)))]);
        }
        let check = |owner: BuiltinAddress<CurrentNetwork>, amount| {
            run_account_finalize(&vm, &program, "check_balance", height, vec![
                Value::from(owner.to_tagged_plaintext()?),
                Value::from(amount_value(amount)),
            ])
        };
        let amount = 40_000_000;
        let migrate = BuiltinAction::Transfer { recipient: projected, amount };
        let opening = amount + legacy.sign(height, migrate)?.body.total_fee()?;
        set_balance(&vm, old, opening)?;
        check(old, opening)?;
        check(new, 0)?;
        accept(&vm, height, &legacy, migrate)?;
        check(old, 0)?;
        check(new, amount)?;
        assert!(check(old, amount).is_err());
        let payout = BuiltinAction::Transfer { recipient: old, amount: 1_000_000 };
        let (fee, outcome) = execute(&vm, height, &maya, payout)?;
        assert!(matches!(outcome, BuiltinOutcome::Accepted(_)));
        check(old, 1_000_000)?;
        check(projected, amount - 1_000_000 - fee)?;
        Ok(())
    }

    #[test]
    fn test_account_address_program_lookup() -> Result<()> {
        use crate::vm::test_helpers::sample_finalize_state;
        use snarkvm_synthesizer_program::StackTrait;

        let (vm, _) = staking_vm()?;
        let height = CurrentNetwork::CREDITS_T_ACTIVATION_HEIGHT.context("Missing activation")?;
        let program = Program::from_str(
            r"
            import credits.aleo;
            program account_reader.aleo;

            mapping saved:
                key as address.public;
                value as u64.public;

            mapping raw:
                key as [u8; 65u32].public;
                value as u64.public;

            function exercise:
                input r0 as [u8; 65u32].public;
                async exercise r0 into r1;
                output r1 as account_reader.aleo/exercise.future;

            finalize exercise:
                input r0 as [u8; 65u32].public;
                set 9u64 into saved[r0];
                set 7u64 into raw[r0];
                get saved[r0] into r1;
                assert.eq r1 9u64;
                remove saved[r0];
                contains saved[r0] into r2;
                assert.eq r2 false;

            view lookup:
                input r0 as [u8; 65u32].public;
                contains credits.aleo/account[r0] into r1;
                assert.eq r1 true;
                get credits.aleo/account[r0] into r2;
                get.or_use credits.aleo/account[r0] 0u64 into r3;
                assert.eq r2 r3;
                contains.dynamic 'credits' 'aleo' 'account'[r0] into r4;
                assert.eq r4 true;
                get.dynamic 'credits' 'aleo' 'account'[r0] into r5 as u64;
                get.or_use.dynamic 'credits' 'aleo' 'account'[r0] 0u64 into r6 as u64;
                assert.eq r2 r5;
                assert.eq r2 r6;
                output r2 as u64.public;

            view fallback:
                input r0 as [u8; 65u32].public;
                get.or_use credits.aleo/account[r0] 0u64 into r1;
                output r1 as u64.public;
        ",
        )?;
        vm.process().lock().add_program(&program)?;
        let stack = vm.process().get_stack(program.id())?;
        for name in program.mappings().keys() {
            vm.finalize_store().initialize_mapping(*program.id(), *name)?;
        }
        let read = |height, name: &str, key| {
            stack.evaluate_view(sample_finalize_state(height), vm.finalize_store(), &name.parse()?, vec![
                Value::Plaintext(key),
            ])
        };
        for (i, signer) in [TestSigner::legacy(92)?, TestSigner::ml_dsa(93), TestSigner::p521(94)?].iter().enumerate() {
            let address = signer.builtin_address()?;
            let key = address.to_tagged_plaintext()?;
            assert!(read(height - 1, "fallback", key.clone()).is_err());
            assert_eq!(read(height, "fallback", key.clone())?, vec![Value::from(amount_value(0))]);
            let amount = 100 + i as u64;
            set_balance(&vm, address, amount)?;
            assert_eq!(read(height, "lookup", key.clone())?, vec![Value::from(amount_value(amount))]);
            run_account_finalize(&vm, &program, "exercise", height, vec![Value::from(key.clone())])?;
            assert_eq!(vm.builtin_balance(*program.id(), "raw".parse()?, &key)?, 7);
            assert!(vm.finalize_store().get_mapping_confirmed(*program.id(), "saved".parse()?)?.is_empty());
        }
        for index in [0, 64] {
            let mut invalid = TestSigner::legacy(92)?.builtin_address()?.to_tagged_plaintext()?;
            let Plaintext::Array(bytes, _) = &mut invalid else { bail!("Expected bytes") };
            bytes[index] = Plaintext::from(Literal::U8(U8::new(3)));
            assert!(read(height, "fallback", invalid.clone()).is_err());
            assert!(run_account_finalize(&vm, &program, "exercise", height, vec![Value::from(invalid)]).is_err());
            assert!(vm.finalize_store().get_mapping_confirmed(*program.id(), "saved".parse()?)?.is_empty());
        }
        Ok(())
    }

    #[test]
    fn test_pq_address_direct_and_alias_balances() -> Result<()> {
        use console::account::{AliasRegistration, AliasRegistry, ZAddress};

        const CREDIT: u64 = 1_000_000;
        let (vm, height) = staking_vm()?;
        let legacy = TestSigner::legacy(801)?;
        let old = legacy.builtin_address()?;
        let maya = TestSigner::ml_dsa(81);
        let short = maya.address()?;
        let long = ZAddress::new(short, [0x11; 1184])?;
        let recipient = long.to_string().parse()?;
        assert_eq!(recipient, maya.builtin_address()?);
        let fresh = TestSigner::ml_dsa(82);
        let target = fresh.builtin_address()?;
        let migrate = BuiltinAction::Transfer { recipient, amount: 40 * CREDIT };
        let reserve = legacy.sign(height, migrate)?.body.total_fee()?;
        set_balance(&vm, old, 40 * CREDIT + reserve)?;
        accept(&vm, height, &legacy, migrate)?;
        assert_eq!(balance(&vm, old)?, 0);
        assert_eq!(balance(&vm, recipient)?, 40 * CREDIT);
        let account = "account".parse()?;
        let old_key = Plaintext::from(Literal::Address(legacy.legacy_address()?));
        assert_eq!(vm.builtin_balance(ProgramID::credits(), account, &old_key)?, 0);
        assert_eq!(
            vm.builtin_balance(ProgramID::credits(), account, &Plaintext::from(Literal::Transparent(short)))?,
            40 * CREDIT
        );
        assert!(!vm.finalize_store().contains_mapping_confirmed(&CREDITS_T_PROGRAM_ID.parse()?, &account)?);
        let pay = BuiltinAction::Transfer { recipient: target, amount: CREDIT };
        let (fee, result) = execute(&vm, height + 1, &maya, pay)?;
        assert!(matches!(result, BuiltinOutcome::Accepted(_)));
        assert_eq!(balance(&vm, recipient)?, 39 * CREDIT - fee);
        assert_eq!(balance(&vm, target)?, CREDIT);

        // The comparison supplies alias authorization to the transfer finalizer in memory.
        let (vm, _) = staking_vm()?;
        let owner = legacy.legacy_address()?;
        let TestSigner::Legacy(old_key) = legacy else { bail!("Missing legacy key") };
        let TestSigner::MlDsa(new_key) = maya else { bail!("Missing replacement key") };
        let mut registry = AliasRegistry::<CurrentNetwork>::new(Default::default())?;
        registry.register(&AliasRegistration::sign(Default::default(), &old_key, &new_key, &mut TestRng::fixed(8))?)?;
        registry.close();
        assert!(!registry.allows_legacy(owner));
        set_balance(&vm, old, 40 * CREDIT)?;
        let mut body = BuiltinBody {
            network: CurrentNetwork::ID,
            genesis: Default::default(),
            state_root: Default::default(),
            expires_at: height + 1,
            base_fee: 0,
            priority_fee: 7,
            salt: [3; 32],
            signer: old,
            action: pay,
        };
        body.base_fee = body.minimum_base_fee()?;
        let proof = registry.prove(owner, &new_key, &body.to_bytes_le()?)?;
        let BuiltinAction::Transfer { recipient: destination, amount } = body.action else { bail!("Expected payment") };
        let after_fee = balance(&vm, body.signer)?.checked_sub(body.total_fee()?).context("Fee underflow")?;
        registry.authorize(owner, &body.to_bytes_le()?, &proof)?;
        let ops = atomic_batch_scope!(vm.finalize_store(), {
            vm.finalize_builtin_transfer(
                body.signer.mapping_key()?,
                &destination,
                "account".parse()?,
                after_fee,
                amount,
            )
        })?;
        assert_eq!(ops.context("Missing alias transfer")?.len(), 2);
        assert_eq!(balance(&vm, old)?, 39 * CREDIT - body.total_fee()?);
        assert_eq!(balance(&vm, recipient)?, 0);
        assert_eq!(balance(&vm, target)?, CREDIT);
        assert!(registry.authorize(owner, &body.to_bytes_le()?, &proof).is_err());
        Ok(())
    }

    #[test]
    fn test_native_staking_bond_and_withdrawal() -> Result<()> {
        let (vm, height) = staking_vm()?;
        let validator = TestSigner::ml_dsa(1);
        let validator_withdrawal = TestSigner::p521(1)?;
        let staker = TestSigner::p521(2)?;
        let staker_withdrawal = TestSigner::ml_dsa(2);
        let newcomer = TestSigner::p521(3)?;
        let long = console::account::ZAddress::new(validator.address()?, [0x11; 1184])?;
        let BuiltinAddress::<CurrentNetwork>::Transparent(validator_address) = long.to_string().parse()? else {
            bail!("Expected transparent validator")
        };
        assert_eq!(validator_address, validator.address()?);
        let staker_address = staker.address()?;
        let validator_key = t_key(&validator_address);
        let staker_key = t_key(&staker_address);
        let newcomer_key = t_key(&newcomer.address()?);
        for signer in [&validator, &validator_withdrawal, &staker, &newcomer] {
            fund(&vm, signer)?;
        }
        let state = TestStake::new(vm.finalize_store(), height)?;

        let deposit = BuiltinAction::BondPublic {
            validator: validator_address,
            withdrawal: staker_withdrawal.address()?,
            amount: MIN_VALIDATOR_STAKE - MIN_VALIDATOR_SELF_STAKE,
        };
        let transfer = BuiltinAction::Transfer { recipient: BuiltinAddress::Transparent(staker_address), amount: 0 };
        assert_eq!(accept(&vm, height - 1, &staker, transfer)?.len(), 1);
        let staker_balance =
            state.amount_at(ProgramID::credits(), "account", &staker.builtin_address()?.mapping_key()?)?;
        assert!(execute(&vm, height - 1, &staker, deposit).is_err());
        assert_eq!(
            state.amount_at(ProgramID::credits(), "account", &staker.builtin_address()?.mapping_key()?)?,
            staker_balance
        );
        decline(&vm, height, &staker, BuiltinAction::BondPublic {
            amount: MIN_BOND_CALL,
            validator: validator_address,
            withdrawal: staker_withdrawal.address()?,
        })?;
        assert!(state.withdrawal(&staker_key)?.is_none());
        assert_eq!(state.count(state.program, &count_key(TRANSPARENT_DELEGATOR_COUNT_KEY))?, 0);
        assert_eq!(accept(&vm, height, &staker, deposit)?.len(), 6);
        assert!(state.validator(&validator_key)?.is_none());
        assert_eq!(state.count(state.program, &count_key(TRANSPARENT_DELEGATOR_COUNT_KEY))?, 1);

        let register = BuiltinAction::BondValidator {
            withdrawal: validator_withdrawal.address()?,
            amount: MIN_VALIDATOR_SELF_STAKE,
            commission: 12,
        };
        decline(&vm, height, &staker, register)?;
        decline(&vm, height, &validator, BuiltinAction::BondValidator {
            withdrawal: validator_address,
            amount: MIN_VALIDATOR_SELF_STAKE,
            commission: 12,
        })?;
        assert_eq!(accept(&vm, height, &validator, register)?.len(), 7);
        assert_eq!(state.count(state.program, &count_key(COMMITTEE_COUNT))?, 1);
        assert_eq!(state.amount("delegated", &validator_key)?, Some(MIN_VALIDATOR_STAKE));
        decline(&vm, height, &validator, BuiltinAction::BondValidator {
            withdrawal: validator_withdrawal.address()?,
            amount: MIN_BOND_CALL,
            commission: 13,
        })?;
        assert_eq!(state.validator(&validator_key)?.context("Missing validator")?.commission, 12);

        accept(&vm, height, &validator, BuiltinAction::SetValidatorState { is_open: false })?;
        decline(&vm, height, &newcomer, BuiltinAction::BondPublic {
            validator: validator_address,
            withdrawal: newcomer.address()?,
            amount: MIN_DELEGATOR_STAKE,
        })?;
        assert!(state.withdrawal(&newcomer_key)?.is_none());
        accept(&vm, height, &staker, BuiltinAction::BondPublic {
            validator: validator_address,
            withdrawal: staker_withdrawal.address()?,
            amount: MIN_BOND_CALL,
        })?;
        assert!(!state.validator(&validator_key)?.context("Missing validator")?.is_open);
        assert_eq!(state.count(state.program, &count_key(TRANSPARENT_DELEGATOR_COUNT_KEY))?, 1);

        let exit = BuiltinAction::UnbondPublic { staker: staker_address, amount: 0 };
        decline(&vm, height, &staker, exit)?;
        decline(&vm, height, &validator_withdrawal, BuiltinAction::UnbondPublic {
            staker: staker_address,
            amount: u64::MAX,
        })?;
        assert!(state.unbond(&staker_key)?.is_none());
        let operations = accept(&vm, height, &validator_withdrawal, exit)?;
        assert_eq!(operations.len(), 10);
        assert!(state.bond(&staker_key)?.is_none());
        assert!(state.validator(&validator_key)?.is_none());
        assert_eq!(state.amount("delegated", &validator_key)?, Some(0));
        assert_eq!(state.count(state.program, &count_key(COMMITTEE_COUNT))?, 0);
        assert_eq!(state.count(state.program, &count_key(TRANSPARENT_DELEGATOR_COUNT_KEY))?, 0);
        let unstaked = state.unbond(&staker_key)?.context("Missing delegator unbond")?;
        assert_eq!(unstaked.amount, MIN_VALIDATOR_STAKE - MIN_VALIDATOR_SELF_STAKE + MIN_BOND_CALL);
        assert_eq!(unstaked.maturity, height + UNBONDING_DELAY);
        assert_eq!(state.unbond(&validator_key)?.context("Missing validator unbond")?.amount, MIN_VALIDATOR_SELF_STAKE);

        let claim = BuiltinAction::ClaimUnbondPublic { staker: staker_address };
        decline(&vm, unstaked.maturity - 1, &newcomer, claim)?;
        accept(&vm, unstaked.maturity, &newcomer, claim)?;
        let withdrawal_key = staker_withdrawal.builtin_address()?.mapping_key()?;
        assert_eq!(state.amount_at(ProgramID::credits(), "account", &withdrawal_key)?, Some(unstaked.amount));
        assert!(state.withdrawal(&staker_key)?.is_none());
        assert!(state.unbond(&staker_key)?.is_none());
        Ok(())
    }

    #[test]
    fn test_native_staking_partial_unbond_and_combined_caps() -> Result<()> {
        let (vm, height) = staking_vm()?;
        let validator = TestSigner::p521(4)?;
        let staker = TestSigner::ml_dsa(3);
        let third_party = TestSigner::p521(5)?;
        let validator_address = validator.address()?;
        let staker_address = staker.address()?;
        let state = TestStake::new(vm.finalize_store(), height)?;
        for signer in [&validator, &staker, &third_party] {
            fund(&vm, signer)?;
        }
        let store = vm.finalize_store();
        let legacy = ProgramID::credits();
        let max_size = consensus_config_value!(CurrentNetwork, MAX_CERTIFICATES, height)
            .context("Missing committee size limit")?;
        let rng = &mut TestRng::fixed(240);
        let legacy_keys = (0..max_size)
            .map(|_| {
                Ok(Plaintext::from(Literal::Address(Address::try_from(&PrivateKey::<CurrentNetwork>::new(rng)?)?)))
            })
            .collect::<Result<Vec<Plaintext<CurrentNetwork>>>>()?;
        let legacy_member = Value::from("{ is_open: true, commission: 0u8 }".parse::<Plaintext<CurrentNetwork>>()?);
        for key in &legacy_keys {
            store.update_key_value(legacy, "committee".parse()?, key.clone(), legacy_member.clone())?;
        }
        let initial_bond = MIN_VALIDATOR_STAKE + 4 * MIN_DELEGATOR_STAKE;
        let register =
            BuiltinAction::BondValidator { withdrawal: third_party.address()?, amount: initial_bond, commission: 4 };
        assert!(execute(&vm, height - 1, &validator, register).is_err());
        assert_eq!(
            state.amount_at(ProgramID::credits(), "account", &validator.builtin_address()?.mapping_key()?)?,
            Some(2 * MIN_VALIDATOR_STAKE)
        );
        decline(&vm, height, &validator, register)?;
        store.remove_key_value(legacy, "committee".parse()?, &legacy_keys[0])?;
        let alias = Plaintext::from(Literal::Address(Committee::<CurrentNetwork>::t_member_alias(&validator_address)?));
        let legacy_delegated = "delegated".parse()?;
        store.update_key_value(legacy, legacy_delegated, alias.clone(), Value::from(amount_value(0)))?;
        decline(&vm, height, &validator, register)?;
        store.remove_key_value(legacy, legacy_delegated, &alias)?;
        accept(&vm, height, &validator, register)?;

        let legacy_count_key = LEGACY_DELEGATOR_COUNT_KEY.parse::<Plaintext<CurrentNetwork>>()?;
        let legacy_metadata = "metadata".parse()?;
        store.update_key_value(
            legacy,
            legacy_metadata,
            legacy_count_key.clone(),
            Value::from(Plaintext::from(Literal::U32(U32::new(MAX_DELEGATORS)))),
        )?;
        let deposit = BuiltinAction::BondPublic {
            validator: validator_address,
            withdrawal: staker_address,
            amount: 2 * MIN_DELEGATOR_STAKE,
        };
        decline(&vm, height, &staker, deposit)?;
        assert!(state.withdrawal(&t_key(&staker_address))?.is_none());
        store.remove_key_value(legacy, legacy_metadata, &legacy_count_key)?;
        accept(&vm, height, &staker, deposit)?;

        accept(&vm, height, &staker, BuiltinAction::UnbondPublic {
            staker: staker_address,
            amount: MIN_DELEGATOR_STAKE,
        })?;
        let staker_key = t_key(&staker_address);
        assert_eq!(state.bond(&staker_key)?.context("Missing residual delegation")?.amount, MIN_DELEGATOR_STAKE);
        let pending = state.unbond(&staker_key)?.context("Missing partial unbond")?;
        assert_eq!(pending.amount, MIN_DELEGATOR_STAKE);
        let balance_before_claim = state
            .amount_at(ProgramID::credits(), "account", &staker.builtin_address()?.mapping_key()?)?
            .context("Missing staker balance")?;
        accept(&vm, pending.maturity, &third_party, BuiltinAction::ClaimUnbondPublic { staker: staker_address })?;
        assert_eq!(
            state.amount_at(ProgramID::credits(), "account", &staker.builtin_address()?.mapping_key()?)?,
            Some(balance_before_claim + pending.amount)
        );
        assert_eq!(state.withdrawal(&staker_key)?, Some(staker_address));
        assert!(state.unbond(&staker_key)?.is_none());

        let validator_key = t_key(&validator_address);
        let validator_exit_height = pending.maturity + 1;
        accept(&vm, validator_exit_height, &third_party, BuiltinAction::UnbondPublic {
            staker: validator_address,
            amount: MIN_BOND_CALL,
        })?;
        assert!(state.validator(&validator_key)?.is_some());
        assert_eq!(
            state.bond(&validator_key)?.context("Missing residual self-bond")?.amount,
            initial_bond - MIN_BOND_CALL
        );
        assert_eq!(
            state.unbond(&validator_key)?.context("Missing validator unbond")?.maturity,
            validator_exit_height + UNBONDING_DELAY
        );
        Ok(())
    }

    #[test]
    fn test_native_staking_storage_error_rolls_back_fee() -> Result<()> {
        let (vm, height) = staking_vm()?;
        let payer = TestSigner::p521(6)?;
        let staker = TestSigner::ml_dsa(4).address()?;
        fund(&vm, &payer)?;
        let state = TestStake::new(vm.finalize_store(), height)?;
        let payer_key = payer.builtin_address()?.mapping_key()?;
        let initial = state.amount_at(ProgramID::credits(), "account", &payer_key)?;
        vm.finalize_store().update_key_value(
            CREDITS_T_PROGRAM_ID.parse()?,
            "unbonding".parse()?,
            t_key(&staker),
            Value::from(amount_value(1)),
        )?;
        assert!(execute(&vm, height, &payer, BuiltinAction::ClaimUnbondPublic { staker }).is_err());
        assert_eq!(state.amount_at(ProgramID::credits(), "account", &payer_key)?, initial);
        Ok(())
    }
    #[test]
    fn test_native_staking_preserves_m1_transfer_finalization() -> Result<()> {
        let (vm, _) = staking_vm()?;
        let height = CurrentNetwork::CREDITS_T_ACTIVATION_HEIGHT.context("Missing transfer activation")?;
        let rng = &mut TestRng::fixed(120);
        let legacy_key = PrivateKey::<CurrentNetwork>::new(rng)?;
        let legacy = Address::try_from(&legacy_key)?;
        let p521 = TestSigner::p521(7)?;
        let ml_dsa = TestSigner::ml_dsa(5);
        let store = vm.finalize_store();
        let account = "account".parse()?;
        let legacy_account = Plaintext::from(Literal::Address(legacy));
        let payer = BuiltinAddress::Legacy(legacy);
        let mut deposit = BuiltinBody {
            network: CurrentNetwork::ID,
            genesis: Default::default(),
            state_root: Default::default(),
            expires_at: height + 1,
            base_fee: 0,
            priority_fee: 7,
            salt: [0; 32],
            signer: payer,
            action: BuiltinAction::Transfer {
                recipient: BuiltinAddress::Transparent(p521.address()?),
                amount: 100 * MIN_BOND_CALL,
            },
        };
        deposit.base_fee = deposit.minimum_base_fee()?;
        let deposit = SignedBuiltin::sign_legacy(deposit, &legacy_key, rng)?;
        let legacy_opening = 200 * MIN_BOND_CALL;
        store.update_key_value(
            ProgramID::credits(),
            account,
            legacy_account.clone(),
            Value::from(amount_value(legacy_opening)),
        )?;
        assert!(matches!(
            atomic_batch_scope!(store, { vm.finalize_builtin(&deposit, crate::vm::test_helpers::sample_finalize_state(height)) })?,
            BuiltinOutcome::Accepted(operations) if operations.len() == 3
        ));
        let (transfer_fee, transfer) = execute(&vm, height, &p521, BuiltinAction::Transfer {
            recipient: BuiltinAddress::Transparent(ml_dsa.address()?),
            amount: 10 * MIN_BOND_CALL,
        })?;
        assert!(matches!(transfer, BuiltinOutcome::Accepted(operations) if operations.len() == 3));
        let (withdraw_fee, withdrawal) =
            execute(&vm, height, &ml_dsa, BuiltinAction::Transfer { recipient: payer, amount: MIN_BOND_CALL })?;
        assert!(matches!(withdrawal, BuiltinOutcome::Accepted(operations) if operations.len() == 3));
        let (self_fee, self_transfer) = execute(&vm, height, &p521, BuiltinAction::Transfer {
            recipient: BuiltinAddress::Transparent(p521.address()?),
            amount: MIN_BOND_CALL,
        })?;
        assert!(matches!(self_transfer, BuiltinOutcome::Accepted(operations) if operations.len() == 1));
        let state = TestStake::new(store, height)?;
        assert_eq!(
            state.amount_at(ProgramID::credits(), "account", &p521.builtin_address()?.mapping_key()?)?,
            Some(90 * MIN_BOND_CALL - transfer_fee - self_fee)
        );
        assert_eq!(
            state.amount_at(ProgramID::credits(), "account", &ml_dsa.builtin_address()?.mapping_key()?)?,
            Some(9 * MIN_BOND_CALL - withdraw_fee)
        );
        assert_eq!(
            vm.builtin_balance(ProgramID::credits(), account, &legacy_account)?,
            legacy_opening - 99 * MIN_BOND_CALL - deposit.body.total_fee()?
        );
        Ok(())
    }
}
