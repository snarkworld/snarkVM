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

use crate::snark::z_pool;
use console::types::Boolean;
#[cfg(test)]
use console::{account::TAddress, types::U32};
use snarkvm_ledger_block::{BuiltinAction, BuiltinAddress, ProtocolVote, PublicCall, SignedBuiltin, ZTransfer};
#[cfg(test)]
use snarkvm_ledger_committee::{MAX_DELEGATORS, MIN_DELEGATOR_STAKE, MIN_VALIDATOR_SELF_STAKE, MIN_VALIDATOR_STAKE};
use snarkvm_ledger_store::FinalizeStorage;
use snarkvm_synthesizer_process::aleo_protocol_controls::{
    FREEZE_MAPPING,
    FreezeWindow,
    NONCE_MAPPING,
    control_key,
    is_proof_switch_enforced,
    protocol_controls_program_id,
};

/// The outcome of applying an authorized native transaction in the block's speculative state.
pub(super) enum BuiltinOutcome<N: Network> {
    UnpayableFee,
    Accepted(Vec<FinalizeOperation<N>>),
    Rejected(FinalizeOperation<N>),
}

impl<N: Network, C: ConsensusStorage<N>> VM<N, C> {
    pub(super) fn ensure_within_transaction_spend_limit(
        kind: &str,
        id: &N::TransactionID,
        compute_spend: u64,
        consensus_version: ConsensusVersion,
    ) -> Result<()> {
        let transaction_spend_limit = consensus_config_value_by_version!(N, TRANSACTION_SPEND_LIMIT, consensus_version)
            .ok_or_else(|| anyhow!("Failed to fetch transaction spend limit"))?;
        ensure!(
            compute_spend <= transaction_spend_limit,
            "{kind} '{id}' exceeds the transaction spend limit with compute_spend: '{compute_spend}'"
        );
        Ok(())
    }

    /// Returns `true` if the proof switch vote would pass in the block at `height`, given the
    /// committed state at the tip. It writes nothing.
    ///
    /// The rule is the one finalize applies (see `tally_protocol_vote`), on the committed nonce and
    /// switch state of the proof system that the vote names. Finalize reads those from the block's
    /// speculative state, so the answers differ for a vote that follows a passing vote in the same
    /// block. Before the proof switch version, no vote passes.
    ///
    /// This checks the vote only. `check_transaction` checks the built-in transaction that carries it.
    pub fn check_protocol_vote(&self, vote: &ProtocolVote<N>, height: u32) -> Result<bool> {
        if !is_proof_switch_enforced::<N>(height) {
            return Ok(false);
        }
        // The round is the starting round of the tallied committee, which the tally does not read.
        Ok(self.tally_protocol_vote(vote, height, 1, false, &mut None)?.is_some())
    }

    /// Tallies a proof switch vote in the block at `state`, and applies it if it passes. Returns
    /// `None` if the vote fails (see `tally_protocol_vote`, which builds `committee` or reads it).
    ///
    /// The nonce and the switch state are read from the block's speculative state, so two votes in
    /// one block are tallied in order.
    ///
    /// A passing vote writes `freeze[k]` and increments `nonce[k]`, where `k` is the control key of
    /// the proof system that the vote names. It reads and writes no other key.
    fn finalize_builtin_protocol_vote(
        &self,
        vote: &ProtocolVote<N>,
        state: FinalizeGlobalState,
        committee: &mut Option<Committee<N>>,
    ) -> Result<Option<Vec<FinalizeOperation<N>>>> {
        let height = state.block_height();
        let Some(nonce) = self.tally_protocol_vote(vote, height, state.block_round(), true, committee)? else {
            return Ok(None);
        };

        // Apply the vote: a disable is in force from the next block until an enable.
        let store = self.finalize_store();
        let program_id = protocol_controls_program_id::<N>();
        let key = control_key::<N>(vote.vote.system.control_key());
        let window = match vote.vote.disables() {
            true => FreezeWindow { start: height.saturating_add(1), end: u32::MAX },
            false => FreezeWindow { start: 0, end: 0 },
        };
        let next_nonce = nonce.checked_add(1).ok_or_else(|| anyhow!("Proof switch nonce overflow"))?;
        Ok(Some(vec![
            store.update_key_value(
                program_id,
                Identifier::from_str(FREEZE_MAPPING)?,
                key.clone(),
                window.to_value()?,
            )?,
            store.update_key_value(
                program_id,
                Identifier::from_str(NONCE_MAPPING)?,
                key,
                Value::from(amount_value(next_nonce)),
            )?,
        ]))
    }

    /// Tallies a proof switch vote for the block at `height`, and returns the nonce it passes on.
    /// Returns `None` if the vote fails: the message is for another network, carries a reserved
    /// action, is on a stale nonce, has expired, or does not change the state; the vote has no
    /// entries; an entry is listed twice, is not a committee member, or its signature does not
    /// verify; or the signers' stake is short of the quorum threshold. It writes nothing.
    ///
    /// The nonce and the switch state are those of the proof system that the vote names. They are
    /// read from the speculative state of the block in progress if `speculative` is set, and from
    /// the committed state otherwise. The committee is always the one in the committed state after
    /// the previous block, as the block rewards read it, so bonds earlier in the block do not count.
    /// `round` is its starting round.
    ///
    /// The committee is needed only by a vote that passes every check on the message, the state and
    /// the list of signers. The tally reads it from `committee`, or builds it into `committee` if
    /// that is `None`. The committed state does not change during a block, so the votes of a block
    /// can share one build.
    fn tally_protocol_vote(
        &self,
        vote: &ProtocolVote<N>,
        height: u32,
        round: u64,
        speculative: bool,
        committee: &mut Option<Committee<N>>,
    ) -> Result<Option<u64>> {
        let message = &vote.vote;
        if message.validate().is_err() || message.network_id != N::ID || height >= message.expires {
            return Ok(None);
        }

        // Read the nonce and switch state.
        let store = self.finalize_store();
        let program_id = protocol_controls_program_id::<N>();
        let freeze_mapping = Identifier::from_str(FREEZE_MAPPING)?;
        let nonce_mapping = Identifier::from_str(NONCE_MAPPING)?;
        let key = control_key::<N>(message.system.control_key());
        let read = |mapping: Identifier<N>| match speculative {
            true => store.get_value_speculative(program_id, mapping, &key),
            false => store.get_value_confirmed(program_id, mapping, &key),
        };
        let nonce = match read(nonce_mapping)? {
            None => 0,
            Some(Value::Plaintext(Plaintext::Literal(Literal::U64(nonce), _))) => *nonce,
            Some(value) => bail!("Invalid value in '{program_id}/{nonce_mapping}' for key '{key}': {value}"),
        };
        if message.nonce != nonce {
            return Ok(None);
        }
        let window = match read(freeze_mapping)? {
            None => FreezeWindow::default(),
            Some(value) => FreezeWindow::from_value(&value)?,
        };
        // A disable is a change while no disable is in force or pending; an enable while one is.
        if message.disables() == window.is_policy_active_at(height) {
            return Ok(None);
        }

        // The vote lists at least one signer, and each signer once.
        let mut signers = HashSet::with_capacity(vote.entries.len());
        if vote.entries.is_empty() || !vote.entries.iter().all(|(address, _)| signers.insert(*address)) {
            return Ok(None);
        }

        // Tally the stake: every signer is a member. The signatures are verified only if the listed
        // stake reaches the threshold, so a list short of it costs no verification.
        let committee = match committee {
            Some(committee) => committee,
            None => committee.insert(self.committed_committee(round)?),
        };
        if !signers.iter().all(|address| committee.is_committee_member(*address))
            || !committee.is_quorum_threshold_reached(&signers)
        {
            return Ok(None);
        }
        if !vote.verify_signatures()? {
            return Ok(None);
        }
        Ok(Some(nonce))
    }

    /// Returns the committee with starting round `round`, built from the committed
    /// `credits.aleo/committee` and `delegated` mappings.
    fn committed_committee(&self, round: u64) -> Result<Committee<N>> {
        let store = self.finalize_store();
        let credits = ProgramID::credits();
        let committee_map = store.get_mapping_confirmed(credits, Identifier::from_str("committee")?)?;
        let delegated_map = store.get_mapping_confirmed(credits, Identifier::from_str("delegated")?)?;
        let committee = committee_and_delegated_maps_into_committee(round, committee_map, delegated_map)?;
        #[cfg(test)]
        self.protocol_vote_committee_builds.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(committee)
    }

    pub(super) fn check_identity_deployment(&self, transaction: &Transaction<N>, height: u32) -> Result<()> {
        if N::CREDITS_T_ACTIVATION_HEIGHT.is_none() {
            return Ok(());
        }
        if let Transaction::Deploy(_, _, owner, deployment, _) = transaction {
            self.check_upgrade_owner(deployment, owner, height)?;
            if N::CREDITS_T_ACTIVATION_HEIGHT.is_some_and(|activation| height < activation) {
                ensure!(
                    !Stack::new(&self.process, deployment.program())?.uses_identities(),
                    "Identity literals are inactive"
                );
            }
        }
        Ok(())
    }

    /// Checks native calls against the current chain before the candidate enters block storage.
    pub(super) fn check_builtins_for_finalize(&self, height: u32, transactions: &Transactions<N>) -> Result<()> {
        cfg_iter!(transactions).try_for_each(|transaction| {
            let transaction = transaction.transaction();
            self.check_identity_deployment(transaction, height)?;
            if let Transaction::Builtin(id, signed) = transaction {
                ensure!(
                    !self.block_store().contains_transaction_id(id)?,
                    "Built-in transaction '{id}' already exists in the ledger"
                );
                self.check_builtin_at(transaction, signed, height)?;
            }
            Ok(())
        })
    }

    /// Checks that a signed native transaction can be included at the candidate height.
    pub(super) fn check_builtin_at(
        &self,
        transaction: &Transaction<N>,
        signed: &SignedBuiltin<N>,
        height: u32,
    ) -> Result<()> {
        Self::ensure_builtin_active(signed, height)?;
        let body = &signed.body;
        ensure!(body.network == N::ID, "Invalid built-in network");
        ensure!(self.block_store().get_block_hash(0)? == Some(body.genesis), "Invalid built-in genesis");
        ensure!(height < body.expires_at, "Built-in transaction expired at height {}", body.expires_at);
        self.block_store()
            .find_block_height_from_state_root(body.state_root)?
            .filter(|h| *h < height)
            .ok_or_else(|| anyhow!("Built-in transaction references an unknown canonical state root"))?;
        ensure!(*transaction.id() == transaction.to_root()?, "Incorrect built-in transaction ID");
        Self::ensure_within_transaction_spend_limit(
            "Built-in",
            &transaction.id(),
            body.finalize_cost()?,
            N::CONSENSUS_VERSION(height)?,
        )?;
        let fee = Self::builtin_fee(signed)?;
        let (program, key) = builtin_account(&body.signer)?;
        let balance = self.finalize_store().get_value_confirmed(program, "account".parse()?, &key)?;
        ensure!(
            matches!(balance, Some(Value::Plaintext(Plaintext::Literal(Literal::U64(balance),_))) if *balance >= fee),
            "Insufficient confirmed public fee balance"
        );
        if matches!(body.action, BuiltinAction::ProtocolVote(_)) {
            ensure!(
                !self.restrictions.restricts_public_call(
                    protocol_controls_program_id(),
                    "protocol_vote".parse()?,
                    &[],
                    height
                ),
                "Restricted protocol vote"
            );
        }
        if let Some(arguments) = credits_inputs(&body.action)? {
            ensure!(
                !self.restrictions.restricts_public_call(program, body.function_name()?.parse()?, &arguments, height),
                "Restricted built-in credits call"
            );
        }
        signed.verify()?;
        self.check_public_call(signed, height)?;
        if let Some(z) = signed.z_transfer() {
            let program = ProgramID::credits();
            let known = |mapping: &str, value: Field<N>| -> Result<bool> {
                self.finalize_store().contains_key_confirmed(
                    program,
                    mapping.parse()?,
                    &Plaintext::from(Literal::Field(value)),
                )
            };
            if z.deposit() == 0 {
                ensure!(known("z_roots", z.root())?, "Unknown Z anchor");
                ensure!(!known("z_spent", z.nullifier())?, "Z input already spent");
            }
            for output in z.outputs() {
                ensure!(!known("z_notes", output.commitment)?, "Duplicate Z commitment");
            }
            signed.verify_z_proof()?;
        }
        Ok(())
    }

    /// Quotes the deployed edition and binds the exact entry point, arguments and compute charge.
    pub fn public_call_action(
        &self,
        call: &PublicCall<N>,
        signer: BuiltinAddress<N>,
        height: u32,
    ) -> Result<BuiltinAction<N>> {
        ensure!(N::PUBLIC_CALL_HEIGHT.is_some_and(|h| height >= h), "Public calls are inactive");
        ensure!(
            !self.restrictions.restricts_public_call(call.program, call.function, &call.inputs, height),
            "Restricted public entry point"
        );
        let stack = self.process().get_stack(call.program)?;
        call.action(
            stack.public_call_cost(call, signer, height, &|p, f| {
                self.restrictions.restricts_nested_call(p, f, height)
            })?,
        )
    }

    fn check_public_call(&self, signed: &SignedBuiltin<N>, height: u32) -> Result<()> {
        if matches!(signed.body.action, BuiltinAction::PublicCall { .. }) {
            let call = signed.public_call().context("Missing public call")?;
            ensure!(
                self.public_call_action(call, signed.body.signer, height)? == signed.body.action,
                "Public call cost or payload mismatch"
            );
        }
        Ok(())
    }

    /// Returns the checked native fee for a signed intent.
    pub(super) fn builtin_fee(signed: &SignedBuiltin<N>) -> Result<u64> {
        let body = &signed.body;
        ensure!(
            body.base_fee >= body.minimum_base_fee_for(signed.scheme())?,
            "Insufficient base fee for built-in transaction"
        );
        body.total_fee()
    }

    pub(super) fn can_pay_builtin_fee(&self, signed: &SignedBuiltin<N>) -> Result<bool> {
        let (program, key) = builtin_account(&signed.body.signer)?;
        Ok(self.builtin_balance(program, "account".parse()?, &key)? >= Self::builtin_fee(signed)?)
    }

    fn builtin_balance(&self, program: ProgramID<N>, account: Identifier<N>, key: &Plaintext<N>) -> Result<u64> {
        match self.finalize_store().get_value_speculative(program, account, key)? {
            None => Ok(0),
            Some(Value::Plaintext(Plaintext::Literal(Literal::U64(balance), _))) => Ok(*balance),
            Some(_) => bail!("Invalid built-in balance in '{program}/{account}'"),
        }
    }

    pub(super) fn ensure_builtin_active(signed: &SignedBuiltin<N>, height: u32) -> Result<()> {
        ensure!(
            N::CREDITS_T_ACTIVATION_HEIGHT.is_some_and(|activation| height >= activation),
            "Native transparent credits are inactive at height {height}"
        );
        check_credits_inputs(signed.body.signer, &signed.body.action)?;
        match signed.body.action {
            BuiltinAction::ProtocolVote(_) => {
                ensure!(is_proof_switch_enforced::<N>(height), "Protocol votes are inactive")
            }
            BuiltinAction::Transfer { recipient, .. } => {
                ensure!(
                    matches!(signed.body.signer, BuiltinAddress::Legacy(_))
                        || N::ONE_WAY_TRANSFER_HEIGHT.is_none_or(|start| height < start)
                        || !matches!(recipient, BuiltinAddress::Legacy(_)),
                    "Transfers from a new identity to a legacy recipient are disabled"
                );
            }
            BuiltinAction::PublicCall { .. } => {
                ensure!(
                    N::CONSENSUS_VERSION(height)?.prices_identities()
                        && N::PUBLIC_CALL_HEIGHT.is_some_and(|h| height >= h),
                    "Public calls are inactive"
                );
            }
            BuiltinAction::ZTransfer { .. } => {
                ensure!(N::CREDITS_Z_ACTIVATION_HEIGHT.is_some_and(|h| height >= h), "Z pool is inactive");
                ensure!(
                    signed.z_transfer().is_some() && matches!(signed.body.signer, BuiltinAddress::Transparent(_)),
                    "Invalid Z call"
                );
            }
            ref action if action.uses_legacy_staker(signed.body.signer) => {
                ensure!(
                    legacy_delegation_active::<N>(height),
                    "Legacy delegation to transparent validators is inactive at height {height}"
                );
            }
            _ => {
                ensure!(
                    N::CREDITS_T_STAKING_HEIGHT.is_some_and(|activation| height >= activation),
                    "Native staking is inactive at height {height}"
                );
            }
        }
        Ok(())
    }

    pub(super) fn builtin_rejection_reason(signed: &SignedBuiltin<N>) -> Result<RejectedReason<N>> {
        if let Some(call) = signed.public_call() {
            return Ok(RejectedReason::VM(Some((call.program, call.edition)), Some(call.function)));
        }
        let program = if matches!(signed.body.action, BuiltinAction::ProtocolVote(_)) {
            protocol_controls_program_id()
        } else {
            ProgramID::credits()
        };
        Ok(RejectedReason::VM(Some((program, 0)), Some(signed.body.function_name()?.parse()?)))
    }

    /// Debits the fee and runs the action in a separate checkpoint within the block's atomic scope.
    #[cfg(test)]
    pub(super) fn finalize_builtin(
        &self,
        signed: &SignedBuiltin<N>,
        state: FinalizeGlobalState,
    ) -> Result<BuiltinOutcome<N>> {
        self.finalize_builtin_with_committee(signed, state, &mut None)
    }

    pub(super) fn finalize_builtin_with_committee(
        &self,
        signed: &SignedBuiltin<N>,
        state: FinalizeGlobalState,
        vote_committee: &mut Option<Committee<N>>,
    ) -> Result<BuiltinOutcome<N>> {
        let height = state.block_height();
        Self::ensure_builtin_active(signed, height)?;
        self.check_public_call(signed, height)?;

        let body = &signed.body;
        let account = Identifier::from_str("account")?;
        let (payer_program, payer_key) = builtin_account(&body.signer)?;
        let payer_balance = self.builtin_balance(payer_program, account, &payer_key)?;
        let Some(balance_after_fee) = payer_balance.checked_sub(Self::builtin_fee(signed)?) else {
            return Ok(BuiltinOutcome::UnpayableFee);
        };

        let store = self.finalize_store();
        ensure!(store.is_atomic_in_progress(), "Native finalization requires an atomic block scope");
        let fee_operation = store.update_key_value(
            payer_program,
            account,
            payer_key.clone(),
            Value::from(amount_value(balance_after_fee)),
        )?;

        store.atomic_checkpoint();
        let action = match &body.action {
            BuiltinAction::ProtocolVote(vote) => self.finalize_builtin_protocol_vote(vote, state, vote_committee),
            BuiltinAction::PublicCall { .. } => signed.public_call().context("Missing public call").and_then(|call| {
                let stack = self.process().get_stack(call.program)?;
                Ok(stack
                    .run_public_call(state, store, call, body.signer, &|p, f| {
                        self.restrictions.restricts_nested_call(p, f, height)
                    })
                    .ok())
            }),
            BuiltinAction::ZTransfer { .. } => CreditsFinalize::new(store).and_then(|mut credits| {
                let transfer = signed.z_transfer().context("Missing Z transfer")?;
                Ok(credits.settle_z(&payer_key, transfer, balance_after_fee)?.then_some(credits.operations))
            }),
            _ => self.finalize_credits_action(state, signed, payer_key),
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

    fn finalize_credits_action(
        &self,
        state: FinalizeGlobalState,
        signed: &SignedBuiltin<N>,
        payer: Plaintext<N>,
    ) -> Result<Option<Vec<FinalizeOperation<N>>>> {
        let store = self.finalize_store();
        let action = &signed.body.action;
        let program = ProgramID::credits();
        if matches!(action, BuiltinAction::BondValidator { .. }) {
            let limit = consensus_config_value!(N, MAX_CERTIFICATES, state.block_height())
                .context("Missing committee limit")? as usize;
            let committee = "committee".parse()?;
            if !store.contains_key_speculative(program, committee, &payer)?
                && (store.get_mapping_speculative(program, committee)?.len() >= limit
                    || CreditsFinalize::new(store)?.staking_count(COMMITTEE_COUNT_KEY)? as usize >= limit)
            {
                return Ok(None);
            }
        }
        if let BuiltinAction::ClaimUnbondPublic { staker } = action {
            // A malformed stored position is a ledger error, distinct from an immature or missing claim.
            if let Some((amount, height)) =
                CreditsFinalize::new(store)?
                    .pair("unbonding", &mixed_staker_key(*staker)?, ["microcredits", "height"])?
            {
                ensure!(
                    matches!(amount, Plaintext::Literal(Literal::U64(_), _))
                        && matches!(height, Plaintext::Literal(Literal::U32(_), _)),
                    "Invalid unbonding position"
                );
            }
        }
        let mut inputs = credits_inputs(action)?.context("Missing credits arguments")?;
        if !matches!(action, BuiltinAction::ClaimUnbondPublic { .. }) {
            inputs.insert(0, payer);
        }
        let stack = self.process().get_stack(program)?;
        let function = signed.body.function_name()?.parse()?;
        match stack.finalize_builtin_credits(state, store, function, inputs) {
            Ok(ops) => Ok(Some(ops)),
            Err(error) => {
                trace!("Built-in credits.aleo/{function} rejected: {error}");
                Ok(None)
            }
        }
    }
}

/// Explicit inputs in credits function order. The implicit caller is absent from restriction indices.
fn credits_inputs<N: Network>(action: &BuiltinAction<N>) -> Result<Option<Vec<Plaintext<N>>>> {
    use BuiltinAction::*;
    let address = |a| builtin_account(&a).map(|(_, key)| key);
    Ok(Some(match *action {
        Transfer { recipient, amount } => vec![address(recipient)?, amount_value(amount)],
        BondValidator { withdrawal, amount, commission } => {
            vec![address(withdrawal)?, amount_value(amount), Plaintext::from(Literal::U8(U8::new(commission)))]
        }
        BondPublic { validator, withdrawal, amount } => {
            vec![address(validator)?, address(withdrawal)?, amount_value(amount)]
        }
        UnbondPublic { staker, amount } => vec![address(staker)?, amount_value(amount)],
        ClaimUnbondPublic { staker } => vec![address(staker)?],
        SetValidatorState { is_open } => vec![Plaintext::from(Literal::Boolean(Boolean::new(is_open)))],
        ProtocolVote(_) | PublicCall { .. } | ZTransfer { .. } => return Ok(None),
    }))
}

fn check_credits_inputs<N: Network>(signer: BuiltinAddress<N>, action: &BuiltinAction<N>) -> Result<()> {
    match *action {
        BuiltinAction::BondValidator { withdrawal, amount, commission } => ensure!(
            signer != withdrawal && amount >= MIN_BOND_CALL && commission <= 100,
            "Invalid bond_validator arguments"
        ),
        BuiltinAction::BondPublic { validator, amount, .. } => {
            ensure!(signer != validator && amount >= MIN_BOND_CALL, "Invalid bond_public arguments")
        }
        _ => (),
    }
    Ok(())
}

fn legacy_delegation_active<N: Network>(height: u32) -> bool {
    N::CREDITS_T_LEGACY_DELEGATION_HEIGHT.is_some_and(|activation| height >= activation)
}

fn builtin_account<N: Network>(address: &BuiltinAddress<N>) -> Result<(ProgramID<N>, Plaintext<N>)> {
    Ok((ProgramID::credits(), mixed_staker_key(*address)?))
}

#[cfg(test)]
fn t_key<N: Network>(address: &TAddress) -> Plaintext<N> {
    transparent_staker_key(*address)
}

fn amount_value<N: Network>(amount: u64) -> Plaintext<N> {
    Plaintext::from(Literal::U64(U64::new(amount)))
}

fn count_key<N: Network>(index: u8) -> Plaintext<N> {
    Plaintext::from(Literal::U8(U8::new(index)))
}

#[cfg(test)]
fn read_address<N: Network>(value: Plaintext<N>) -> Result<TAddress> {
    let Plaintext::Literal(Literal::Transparent(address), _) = value else { bail!("Expected a transparent identity") };
    Ok(address)
}

const MIN_BOND_CALL: u64 = 1_000_000;
#[cfg(test)]
const UNBONDING_DELAY: u32 = 360;

#[cfg(test)]
#[derive(Clone, Copy)]
struct NativeBond {
    validator: TAddress,
    amount: u64,
}

#[cfg(test)]
#[derive(Clone, Copy)]
struct NativeUnbond {
    amount: u64,
    maturity: u32,
}

#[cfg(test)]
#[derive(Clone, Copy)]
struct NativeValidator {
    is_open: bool,
    commission: u8,
}

/// Records ordered finalize operations inside a native credits action.
struct CreditsFinalize<'a, N: Network, F: FinalizeStorage<N>> {
    store: &'a FinalizeStore<N, F>,
    program: ProgramID<N>,
    operations: Vec<FinalizeOperation<N>>,
}

impl<'a, N: Network, F: FinalizeStorage<N>> CreditsFinalize<'a, N, F> {
    fn new(store: &'a FinalizeStore<N, F>) -> Result<Self> {
        let program = ProgramID::credits();
        Ok(Self { store, program, operations: Vec::new() })
    }

    fn settle_z(&mut self, payer: &Plaintext<N>, z: &ZTransfer<N>, balance: u64) -> Result<bool> {
        let field = |value| Plaintext::from(Literal::Field(value));
        if z.deposit() == 0 {
            let spent = field(z.nullifier());
            if self.amount("z_roots", &field(z.root()))?.is_none()
                || self.plaintext(self.program, "z_spent", &spent)?.is_some()
            {
                return Ok(false);
            }
            self.write("z_spent", &spent, Plaintext::from(Literal::Boolean(Boolean::new(true))))?;
        }
        if z.deposit() != 0 || z.withdrawal() != 0 {
            let pool = self.amount("z_metadata", &count_key(1))?.unwrap_or(0);
            let Some(new_pool) = pool.checked_add(z.deposit()).and_then(|p| p.checked_sub(z.withdrawal())) else {
                return Ok(false);
            };
            let Some(new_balance) = balance.checked_sub(z.deposit()).and_then(|b| b.checked_add(z.withdrawal())) else {
                return Ok(false);
            };
            self.write_at(ProgramID::credits(), "account", payer, amount_value(new_balance))?;
            self.write("z_metadata", &count_key(1), amount_value(new_pool))?;
        }
        if z.outputs().is_empty() {
            return Ok(true);
        }
        let mut count = self.amount("z_metadata", &count_key(0))?.unwrap_or(0);
        let mut root = Field::zero();
        let empty = z_pool::empty()?;
        for output in z.outputs() {
            let key = field(output.commitment);
            if count >= u64::from(u32::MAX) || self.amount("z_notes", &key)?.is_some() {
                return Ok(false);
            }
            self.write("z_notes", &key, amount_value(count))?;
            root = z_pool::leaf(output.commitment)?;
            // Only the first completed left subtree becomes a new frontier entry.
            let save_at = count.trailing_ones();
            for level in 0..z_pool::DEPTH {
                let slot = count_key(level);
                if count >> level & 1 == 0 {
                    if u32::from(level) == save_at {
                        self.write("z_frontier", &slot, field(root))?;
                    }
                    root = z_pool::parent(root, empty)?;
                } else {
                    let Some(Plaintext::Literal(Literal::Field(left), _)) =
                        self.plaintext(self.program, "z_frontier", &slot)?
                    else {
                        bail!("Missing Z frontier entry")
                    };
                    root = z_pool::parent(left, root)?;
                }
            }
            count += 1;
        }
        self.write("z_metadata", &count_key(0), amount_value(count))?;
        self.write("z_roots", &field(root), amount_value(count))?;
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

    fn staking_count(&self, key: &str) -> Result<u32> {
        match self.plaintext(self.program, "metadata", &key.parse()?)? {
            None => Ok(0),
            Some(Plaintext::Literal(Literal::U32(count), _)) => Ok(*count),
            Some(_) => bail!("Invalid staking count in '{}/metadata'", self.program),
        }
    }

    #[cfg(test)]
    fn withdrawal(&self, key: &Plaintext<N>) -> Result<Option<TAddress>> {
        self.plaintext(self.program, "withdraw", key)?.map(read_address).transpose()
    }

    #[cfg(test)]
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

    #[cfg(test)]
    fn bond(&self, key: &Plaintext<N>) -> Result<Option<NativeBond>> {
        match self.pair("bonded", key, ["validator", "microcredits"])? {
            None => Ok(None),
            Some((validator, Plaintext::Literal(Literal::U64(amount), _))) => {
                Ok(Some(NativeBond { validator: read_address(validator)?, amount: *amount }))
            }
            Some(_) => bail!("Invalid transparent bond state"),
        }
    }

    #[cfg(test)]
    fn unbond(&self, key: &Plaintext<N>) -> Result<Option<NativeUnbond>> {
        match self.pair("unbonding", key, ["microcredits", "height"])? {
            None => Ok(None),
            Some((Plaintext::Literal(Literal::U64(amount), _), Plaintext::Literal(Literal::U32(height), _))) => {
                Ok(Some(NativeUnbond { amount: *amount, maturity: *height }))
            }
            Some(_) => bail!("Invalid transparent unbonding state"),
        }
    }

    #[cfg(test)]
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

    #[cfg(test)]
    fn write_pair(&mut self, mapping: &str, key: &Plaintext<N>, fields: [(&str, Plaintext<N>); 2]) -> Result<()> {
        let fields = fields.into_iter().map(|(name, value)| Ok((name.parse()?, value))).collect::<Result<_>>()?;
        self.write(mapping, key, Plaintext::Struct(fields, OnceLock::new()))
    }

    #[cfg(test)]
    fn write_unbond(&mut self, key: &Plaintext<N>, unbond: NativeUnbond) -> Result<()> {
        self.write_pair("unbonding", key, [
            ("microcredits", amount_value(unbond.amount)),
            ("height", Plaintext::from(Literal::U32(U32::new(unbond.maturity)))),
        ])
    }

    #[cfg(test)]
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
    use crate::vm::test_helpers::CurrentNetwork;
    use console::account::{MlDsa65SigningKey, P521SigningKey, p521_builtin_public_key};
    use snarkvm_ledger_block::BuiltinBody;
    use snarkvm_ledger_store::{StorageMode, atomic_batch_scope, helpers::memory::ConsensusMemory};

    type TestVm = VM<CurrentNetwork, ConsensusMemory<CurrentNetwork>>;
    type TestStake<'a> = CreditsFinalize<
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

    #[test]
    fn test_public_call_nested() -> Result<()> {
        use crate::vm::test_helpers::sample_finalize_state;
        let (vm, _) = staking_vm()?;
        let asset: Program<CurrentNetwork> = r"
program nested_asset.aleo;

mapping balances:
    key as address.public;
    value as u64.public;

function increment:
    input r0 as u64.public;
    add r0 1u64 into r1;
    output r1 as u64.public;

function record_call:
    input r0 as u64.public;
    async record_call self.caller self.signer r0 into r1;
    output r1 as nested_asset.aleo/record_call.future;

finalize record_call:
    input r0 as address.public;
    input r1 as address.public;
    input r2 as u64.public;
    assert.eq r0 public_router.aleo;
    set r2 into balances[r1];
"
        .parse()?;
        let router: Program<CurrentNetwork> = r"
import nested_asset.aleo;
program public_router.aleo;

mapping calls:
    key as address.public;
    value as u64.public;

function forward:
    input r0 as u64.public;
    call nested_asset.aleo/increment r0 into r1;
    call nested_asset.aleo/record_call r1 into r2;
    async forward r2 self.signer r1 into r3;
    output r3 as public_router.aleo/forward.future;

finalize forward:
    input r0 as nested_asset.aleo/record_call.future;
    input r1 as address.public;
    input r2 as u64.public;
    await r0;
    set r2 into calls[r1];
    assert.eq r2 5u64;
"
        .parse()?;
        let store = vm.finalize_store();
        for (program, name) in [(&asset, "balances"), (&router, "calls")] {
            vm.process().lock().add_program(program)?;
            store.initialize_mapping(*program.id(), name.parse()?)?;
        }
        let height = CurrentNetwork::ONE_WAY_TRANSFER_HEIGHT.context("Missing activation")?;
        let signer = TestSigner::ml_dsa(15);
        fund(&vm, &signer)?;
        let payer = signer.builtin_address()?;
        let key = builtin_account(&payer)?.1;
        for (input, success) in [("4u64", true), ("5u64", false)] {
            let mut call = PublicCall::new(*router.id(), 0, "forward".parse()?, vec![input.parse()?])?;
            for pins in [vec![], vec![0], vec![1, 0], vec![0, 1], vec![0, 0, 0]] {
                call.callee_editions = pins;
                assert!(vm.public_call_action(&call, payer, height).is_err());
            }
            call.callee_editions = vec![0, 0];
            if CurrentNetwork::PUBLIC_CALL_HEIGHT.is_none() {
                assert!(vm.public_call_action(&call, payer, height).is_err());
                assert!(vm.public_call_action(&call, payer, u32::MAX).is_err());
                continue;
            }
            let action = vm.public_call_action(&call, payer, height)?;
            let signed = signer.sign(height, action)?.with_public_call(call.clone())?;
            assert_eq!(SignedBuiltin::from_bytes_le(&signed.to_bytes_le()?)?, signed);
            call.callee_editions[1] = 1;
            assert!(signed.clone().with_public_call(call).is_err());
            let before = balance(&vm, payer)?;
            let outcome = atomic_batch_scope!(store, { vm.finalize_builtin(&signed, sample_finalize_state(height)) })?;
            match outcome {
                BuiltinOutcome::Accepted(ops) if success => assert_eq!(ops.len(), 3),
                BuiltinOutcome::Rejected(_) if !success => (),
                _ => bail!("Unexpected nested result"),
            }
            assert_eq!(balance(&vm, payer)?, before - signed.body.total_fee()?);
            for (program, name) in [(&asset, "balances"), (&router, "calls")] {
                assert_eq!(store.get_value_speculative(*program.id(), name.parse()?, &key)?, Some("5u64".parse()?));
            }
        }
        Ok(())
    }

    #[test]
    fn test_public_call() -> Result<()> {
        let (vm, _) = staking_vm()?;
        let program: Program<CurrentNetwork> = r"
program assets.aleo;

mapping balances:
    key as address.public;
    value as u128.public;

closure plus_one:
    input r0 as u128;
    add r0 1u128 into r1;
    output r1 as u128;

function check_amount:
    input r0 as u128.public;
    call plus_one r0 into r1;
    assert.eq r1 2u128;
    output r1 as u128.public;

function transfer_public:
    input r0 as address.public;
    input r1 as u128.public;
    call plus_one r1 into r2;
    async transfer_public r0 r2 self.signer into r3;
    output r3 as assets.aleo/transfer_public.future;

finalize transfer_public:
    input r0 as address.public;
    input r1 as u128.public;
    input r2 as address.public;
    get balances[r2] into r3;
    sub r3 r1 into r4;
    set r4 into balances[r2];
    get.or_use balances[r0] 0u128 into r5;
    add r5 r1 into r6;
    set r6 into balances[r0];

function hidden:
    input r0 as u128.private;
    add r0 1u128 into r1;
    output r1 as u128.public;
"
        .parse()?;
        vm.process().lock().add_program(&program)?;
        vm.finalize_store().initialize_mapping(*program.id(), "balances".parse()?)?;
        test_public_balances(&vm, *program.id(), false)
    }

    fn test_public_balances(vm: &TestVm, program: ProgramID<CurrentNetwork>, issuer: bool) -> Result<()> {
        use crate::vm::test_helpers::sample_finalize_state;
        let store = vm.finalize_store();
        let height = CurrentNetwork::ONE_WAY_TRANSFER_HEIGHT.context("Missing migration height")?;
        let old = TestSigner::legacy(88)?;
        let new = TestSigner::ml_dsa(16);
        let third = TestSigner::p521(17)?;
        fund(vm, &old)?;
        fund(vm, &new)?;
        let balances = "balances".parse()?;
        let key = |signer: &TestSigner| -> Result<_> { Ok(builtin_account(&signer.builtin_address()?)?.1) };
        let read = |signer: &TestSigner| store.get_value_speculative(program, balances, &key(signer)?);
        store.update_key_value(program, balances, key(&old)?, "100u128".parse()?)?;
        let set_pause = |pause: bool| -> Result<()> {
            store.update_key_value(program, "pause".parse()?, "true".parse()?, pause.to_string().parse()?)?;
            Ok(())
        };
        if issuer {
            set_pause(false)?;
        }
        if CurrentNetwork::PUBLIC_CALL_HEIGHT.is_none() {
            for (sender, recipient) in [(&old, &new), (&new, &third), (&new, &old)] {
                let call =
                    PublicCall::new(program, 0, "transfer_public".parse()?, vec![key(recipient)?, "10u128".parse()?])?;
                assert!(vm.public_call_action(&call, sender.builtin_address()?, height).is_err());
                assert!(call.action(1).is_err());
            }
            assert_eq!(read(&old)?, Some("100u128".parse()?));
            assert_eq!(read(&new)?, None);
            return Ok(());
        }
        let pay = |sender: &TestSigner, recipient: &TestSigner, amount: u128, accepted: bool| -> Result<()> {
            let call = PublicCall::new(program, 0, "transfer_public".parse()?, vec![
                key(recipient)?,
                format!("{amount}u128").parse()?,
            ])?;
            let action = vm.public_call_action(&call, sender.builtin_address()?, height)?;
            let signed = sender.sign(height, action)?.with_public_call(call.clone())?;
            let mut bytes = signed.to_bytes_le()?;
            assert_eq!(SignedBuiltin::from_bytes_le(&bytes)?, signed);
            let transaction = Transaction::from_builtin(signed.clone())?;
            assert_eq!(transaction.to_string().parse::<Transaction<CurrentNetwork>>()?, transaction);
            *bytes.last_mut().context("Missing call payload")? ^= 1;
            assert!(SignedBuiltin::<CurrentNetwork>::from_bytes_le(&bytes).is_err());
            let before = balance(vm, sender.builtin_address()?)?;
            let result = atomic_batch_scope!(store, { vm.finalize_builtin(&signed, sample_finalize_state(height)) })?;
            match result {
                BuiltinOutcome::Accepted(ops) if accepted => {
                    assert_eq!(ops.len(), 3);
                    ConfirmedTransaction::accepted_builtin(0, transaction, ops)?;
                }
                BuiltinOutcome::Rejected(fee) if !accepted => {
                    ConfirmedTransaction::rejected_builtin(0, transaction, vec![fee])?;
                }
                _ => bail!("Unexpected public call result"),
            }
            assert_eq!(balance(vm, sender.builtin_address()?)?, before - signed.body.total_fee()?);
            Ok(())
        };
        pay(&old, &new, 70, true)?;
        pay(&new, &third, 20, true)?;
        pay(&new, &third, 99, false)?;
        let mut invalid = PublicCall::new(program, 0, "transfer_public".parse()?, vec![key(&old)?, "1u128".parse()?])?;
        assert!(vm.public_call_action(&invalid, new.builtin_address()?, height).is_err());
        invalid.inputs[0] = key(&third)?;
        assert!(vm.public_call_action(&invalid, new.builtin_address()?, height - 1).is_err());
        invalid.edition = 1;
        assert!(vm.public_call_action(&invalid, new.builtin_address()?, height).is_err());
        invalid.edition = 0;
        invalid.inputs[1] = "1u64".parse()?;
        assert!(vm.public_call_action(&invalid, new.builtin_address()?, height).is_err());
        invalid.inputs[1] = "1u128".parse()?;
        let underpriced = new.sign(height, invalid.action(1)?)?.with_public_call(invalid.clone())?;
        assert!(vm.check_public_call(&underpriced, height).is_err());
        invalid.inputs[1] = "2u128".parse()?;
        assert!(underpriced.with_public_call(invalid).is_err());
        assert_eq!(read(&new)?, Some("50u128".parse()?));
        assert_eq!(read(&old)?, Some(if issuer { "30u128" } else { "29u128" }.parse()?));
        if issuer {
            set_pause(true)?;
            pay(&new, &third, 1, false)?;
            set_pause(false)?;
            store.update_key_value(
                "usdcx_freezelist.aleo".parse()?,
                "freeze_list".parse()?,
                key(&third)?,
                "true".parse()?,
            )?;
            pay(&new, &third, 2, false)?;
        } else {
            for (amount, succeeds) in [("1u128", true), ("2u128", false)] {
                let call = PublicCall::new(program, 0, "check_amount".parse()?, vec![amount.parse()?])?;
                let action = vm.public_call_action(&call, new.builtin_address()?, height)?;
                let signed = new.sign(height, action)?.with_public_call(call)?;
                let result =
                    atomic_batch_scope!(store, { vm.finalize_builtin(&signed, sample_finalize_state(height)) })?;
                match result {
                    BuiltinOutcome::Accepted(ops) if succeeds => {
                        assert_eq!(ops.len(), 1);
                        ConfirmedTransaction::accepted_builtin(0, Transaction::from_builtin(signed)?, ops)?;
                    }
                    BuiltinOutcome::Rejected(_) if !succeeds => (),
                    _ => bail!("Unexpected public assertion result"),
                }
            }
            let hidden = PublicCall::new(program, 0, "hidden".parse()?, vec!["1u128".parse()?])?;
            assert!(vm.public_call_action(&hidden, new.builtin_address()?, height).is_err());
        }
        assert_eq!(read(&new)?, Some("50u128".parse()?));
        assert_eq!(read(&third)?, Some(if issuer { "20u128" } else { "21u128" }.parse()?));
        Ok(())
    }

    #[test]
    #[ignore = "requires FREEZE_LIST_SOURCE with the issuer programs and the hash-ordered verifier"]
    fn test_issuer_freeze_list_hash_order() -> Result<()> {
        use crate::vm::test_helpers::CurrentAleo;
        let source = std::path::PathBuf::from(std::env::var("FREEZE_LIST_SOURCE")?);
        let (vm, _) = staking_vm()?;
        for name in [
            "merkle_hash_v2",
            "usdcx_multisig_core",
            "usad_multisig_core",
            "usdcx_freezelist",
            "usad_freezelist",
            "usdcx_stablecoin",
            "usad_stablecoin",
            "jusd_token_production",
        ] {
            let text = std::fs::read_to_string(source.join(format!("{name}.aleo")))?;
            let program = Program::from_str(&text)?;
            assert_eq!(program.id().to_string(), format!("{name}.aleo"));
            vm.process().lock().add_program(&program)?;
            for mapping in program.mappings().keys() {
                vm.finalize_store().initialize_mapping(*program.id(), *mapping)?;
            }
        }
        test_public_balances(&vm, "usdcx_stablecoin.aleo".parse()?, true)?;

        let mut rng = TestRng::fixed(4055);
        let key = PrivateKey::<CurrentNetwork>::new(&mut rng)?;
        let mut leaves = (0..3)
            .map(|_| {
                let owner = PrivateKey::new(&mut rng)?;
                let value = Value::from(Literal::Address(Address::try_from(&owner)?));
                Ok((CurrentNetwork::hash_psd2(&value.to_fields()?)?, value, owner))
            })
            .collect::<Result<Vec<_>>>()?;
        leaves.sort_by_key(|(hash, _, _)| *hash);
        let (lo, hi) = (leaves[0].0, leaves[2].0);
        let pair = format!("[1field, {lo}, {hi}]").parse::<Value<CurrentNetwork>>()?;
        let root = Value::from(Literal::Field(CurrentNetwork::hash_psd4(&pair.to_fields()?)?));
        let proof =
            |a, b, index| format!("{{ siblings: [{a}, {b}, {}], leaf_index: {index}u32 }}", ["0field"; 14].join(", "));
        let left = proof(lo, hi, 0);
        let right = proof(hi, lo, 1);
        let bounds = format!("[{left}, {right}]");
        let mut verify = |function: &str, index: usize, path: &str| -> Result<()> {
            let inputs = [leaves[index].1.clone(), path.parse::<Value<CurrentNetwork>>()?];
            let auth = vm.process().authorize::<CurrentAleo, _>(
                &key,
                "merkle_hash_v2.aleo",
                function,
                inputs.into_iter(),
                &mut rng,
            )?;
            let response = vm.process().evaluate::<CurrentAleo>(auth)?;
            ensure!(response.outputs() == std::slice::from_ref(&root), "Unexpected freeze-list root");
            Ok(())
        };
        verify("verify_inclusion", 0, &left)?;
        verify("verify_inclusion", 2, &right)?;
        verify("verify_non_inclusion", 1, &bounds)?;
        assert!(verify("verify_non_inclusion", 0, &bounds).is_err());
        assert!(verify("verify_non_inclusion", 2, &bounds).is_err());
        assert!(verify("verify_non_inclusion", 1, &format!("[{right}, {left}]")).is_err());

        // Each inline check must pass the same root to finalize as the standalone verifier.
        let Value::Plaintext(expected) = root else { bail!("Expected a field root") };
        let destination = Value::from(Literal::Address(Address::try_from(&key)?));
        for program in ["usdcx_stablecoin.aleo", "usad_stablecoin.aleo", "jusd_token_production.aleo"] {
            for function in ["get_credentials", "transfer_private", "transfer_private_to_public"] {
                if program == "jusd_token_production.aleo" && function == "get_credentials" {
                    continue;
                }
                for (index, (_, owner, signer)) in leaves.iter().take(2).enumerate() {
                    let mut inputs = vec![];
                    if function != "get_credentials" {
                        let record = format!(
                            "{{ owner: {owner}.private, amount: 10u128.private, _nonce: 0group.public, _version: 1u8.public }}"
                        );
                        inputs.extend([destination.clone(), "3u128".parse()?, record.parse()?]);
                    }
                    inputs.push(bounds.parse()?);
                    let response = (|| -> Result<_> {
                        let auth = vm.process().authorize::<CurrentAleo, _>(
                            signer,
                            program,
                            function,
                            inputs.into_iter(),
                            &mut rng,
                        )?;
                        Ok(vm.process().evaluate::<CurrentAleo>(auth)?)
                    })();
                    if index == 0 {
                        assert!(response.is_err(), "{program}/{function} allowed a frozen signer");
                        continue;
                    }
                    let response = response.with_context(|| format!("{program}/{function} rejected a valid gap"))?;
                    let Some(Value::Future(future)) = response.outputs().last() else { bail!("Missing issuer future") };
                    let position = usize::from(
                        program == "jusd_token_production.aleo" && function == "transfer_private_to_public",
                    );
                    let console::program::Argument::Plaintext(actual) = &future.arguments()[position] else {
                        bail!("Missing issuer root")
                    };
                    assert_eq!(actual, &expected);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn test_identity_instructions() -> Result<()> {
        use crate::vm::test_helpers::{CurrentAleo, sample_finalize_state};
        use console::{
            account::{IdentitySignature, KemBinding, ZSigningKey},
            program::LiteralType,
        };
        use snarkvm_synthesizer_program::StackTrait;

        let Some(height) = CurrentNetwork::CREDITS_T_ACTIVATION_HEIGHT else { return Ok(()) };
        let (vm, _) = staking_vm()?;
        for op in ["lt", "lte", "gt", "gte"] {
            let invalid = Program::from_str(&format!(
                "program unordered.aleo;
                function echo:
                    input r0 as address.public;
                    output r0 as address.public;
                view compare:
                    input r0 as address.public;
                    input r1 as address.public;
                    {op} r0 r1 into r2;
                    output r2 as boolean.public;
                constructor:
                    assert.eq edition 0u16;"
            ))?;
            assert!(vm.process().lock().add_program(&invalid).is_err());
        }
        let program = Program::from_str(
            r"
            program recipients.aleo;

            mapping balances:
                key as address.public;
                value as u64.public;

            function echo:
                input r0 as address.public;
                output r0 as address.public;

            view inspect:
                input r0 as address.public;
                input r1 as address.public;
                is.eq r0 r1 into r2;
                get.or_use balances[r1] 0u64 into r3;
                output r2 as boolean.public;
                output r3 as u64.public;

            view hash_owner:
                input r0 as address.public;
                hash.psd2 r0 into r1 as field;
                output r1 as field.public;

            view hash_list:
                input r0 as [address; 2u32].public;
                hash.bhp256 r0 into r1 as field;
                output r1 as field.public;

            view commit_list:
                input r0 as [address; 2u32].public;
                commit.bhp256 r0 1scalar into r1 as field;
                output r1 as field.public;

            constructor:
                assert.eq edition 0u16;
        ",
        )?;
        vm.process().lock().add_program(&program)?;
        let stack = vm.process().get_stack(program.id())?;
        vm.finalize_store().initialize_mapping(*program.id(), "balances".parse()?)?;
        let old = TestSigner::legacy(42)?.legacy_address()?;
        let legacy = Literal::<CurrentNetwork>::Address(old);
        assert_eq!(legacy.to_bytes_le()?, [vec![0, 0], old.to_bytes_le()?].concat());
        let mut rng = TestRng::fixed(109);
        let caller = PrivateKey::new(&mut rng)?;
        let message = Value::from(amount_value(37));
        for signer in [TestSigner::p521(4)?, TestSigner::ml_dsa(108)] {
            let key = match &signer {
                TestSigner::P521(key) => ZSigningKey::P521(key),
                TestSigner::MlDsa(key) => ZSigningKey::MlDsa65(key),
                _ => unreachable!(),
            };
            let kem = KemBinding::ml_kem_768([3; 64]);
            let short = TAddress::from_signer(key, kem);
            let identity = Literal::Transparent(short);
            let signature: Literal<CurrentNetwork> =
                Literal::IdentitySignature(IdentitySignature::sign_program(key, kem, &message.to_bytes_le()?)?);
            assert_eq!(identity.to_type(), LiteralType::Address);
            assert!(identity.cast(LiteralType::Field).is_err());
            assert!(identity.cast_lossy(LiteralType::Group).is_err());
            assert!(signature.to_bytes_le().is_err());
            assert!(Literal::<CurrentNetwork>::from_str(&signature.to_string()).is_err());
            {
                let literal = &identity;
                assert_eq!(&Literal::from_str(&literal.to_string())?, literal);
                assert_eq!(&Literal::from_bytes_le(&literal.to_bytes_le()?)?, literal);
                assert_eq!(&Literal::from_bits_le(literal.variant(), &literal.to_bits_le())?, literal);
                assert_eq!(&Literal::from_bits_be(literal.variant(), &literal.to_bits_be())?, literal);
            }
            let plaintext = Plaintext::from(&identity);
            let bits = plaintext.to_bits_le();
            assert_eq!(&bits[2..10], &[false; 8]);
            assert_eq!(&bits[10..26], &520u16.to_bits_le());
            assert_eq!(&bits[26..], &short.as_bytes().to_bits_le());
            assert_eq!(Plaintext::from_bits_le(&bits)?, plaintext);
            let big = plaintext.to_bits_be();
            let decoded = Plaintext::from_bits_be(&big)?;
            assert_eq!(decoded, plaintext);
            assert_eq!(decoded.to_bits_le(), bits);
            let pair = Plaintext::Array(vec![plaintext.clone(), amount_value(23)], Default::default());
            let little = pair.to_bits_le();
            let big = pair.to_bits_be();
            assert_eq!(Plaintext::<CurrentNetwork>::from_bits_be(&big)?.to_bits_le(), little);
            assert_eq!(Plaintext::<CurrentNetwork>::from_bits_le(&little)?.to_bits_be(), big);
            let mut invalid = bits;
            invalid[2..10].copy_from_slice(&18u8.to_bits_le());
            assert!(Plaintext::<CurrentNetwork>::from_bits_le(&invalid).is_err());
            let user = Value::from(&identity);
            assert!(
                vm.process()
                    .authorize::<CurrentAleo, _>(&caller, program.id(), "echo", [user.clone()].into_iter(), &mut rng)
                    .is_err()
            );
            vm.finalize_store().update_key_value(
                *program.id(),
                "balances".parse()?,
                Plaintext::from(&identity),
                message.clone(),
            )?;
            let check = |at, name: &str, args| {
                stack.evaluate_view(sample_finalize_state(at), vm.finalize_store(), &name.parse()?, args)
            };
            let old = Value::from(&legacy);
            let yes = Value::from(Literal::Boolean(Boolean::new(true)));
            let no = Value::from(Literal::Boolean(Boolean::new(false)));
            assert!(check(height - 1, "inspect", vec![old.clone(), user.clone()]).is_err());
            assert_eq!(check(height, "inspect", vec![old.clone(), user.clone()])?, vec![no, message.clone()]);
            assert_eq!(check(height, "inspect", vec![user.clone(), user.clone()])?, vec![yes, message.clone()]);
            let hashed = check(height, "hash_owner", vec![user.clone()])?;
            assert_eq!(hashed, vec![Value::from(Literal::Field(CurrentNetwork::hash_psd2(&user.to_fields()?)?))]);
            assert_ne!(hashed, check(height, "hash_owner", vec![old.clone()])?);
            for op in ["hash_list", "commit_list"] {
                let original = check(height, op, vec![format!("[{old}, {old}]").parse()?])?;
                let mixed = check(height, op, vec![format!("[{old}, {user}]").parse()?])?;
                assert_ne!(original, mixed);
                assert_ne!(mixed, check(height, op, vec![format!("[{user}, {old}]").parse()?])?);
            }
        }
        Ok(())
    }

    fn staking_vm() -> Result<(TestVm, u32)> {
        let vm = TestVm::from(ConsensusStore::open(StorageMode::new_test(None))?)?;
        let staking = CurrentNetwork::CREDITS_T_STAKING_HEIGHT.context("Missing development staking height")?;
        Ok((vm, staking))
    }

    fn fund(vm: &TestVm, signer: &TestSigner) -> Result<()> {
        set_balance(vm, signer.builtin_address()?, 2 * MIN_VALIDATOR_STAKE)
    }

    fn set_balance(vm: &TestVm, address: BuiltinAddress<CurrentNetwork>, amount: u64) -> Result<()> {
        let (program, key) = builtin_account(&address)?;
        vm.finalize_store().update_key_value(program, "account".parse()?, key, Value::from(amount_value(amount)))?;
        Ok(())
    }

    fn balance(vm: &TestVm, address: BuiltinAddress<CurrentNetwork>) -> Result<u64> {
        let (program, key) = builtin_account(&address)?;
        vm.builtin_balance(program, "account".parse()?, &key)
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
                BuiltinOutcome::UnpayableFee => (),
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
            withdrawal: BuiltinAddress::Transparent(withdrawal.address()?),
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
        let state = TestStake::new(vm.finalize_store())?;
        let deposit = BuiltinAction::BondPublic {
            validator: BuiltinAddress::Transparent(validator_address),
            withdrawal: owner,
            amount: MIN_DELEGATOR_STAKE,
        };

        assert_eq!(height, 1200);
        let opening_balance = balance(&vm, owner)?;
        assert!(execute(&vm, height - 1, &staker, deposit.clone()).is_err());
        assert_eq!(balance(&vm, owner)?, opening_balance);
        assert_eq!(accept(&vm, height, &staker, deposit.clone())?.len(), 6);
        assert_eq!(state.withdrawal_for_staker(&staker_key, owner)?, Some(owner));
        assert_eq!(state.amount("delegated", &validator_key)?, Some(MIN_DELEGATOR_STAKE));
        assert!(state.validator(&validator_key)?.is_none());

        register(&vm, height, &validator, &validator_withdrawal, MIN_VALIDATOR_STAKE)?;
        let opening_balance = balance(&vm, owner)?;
        let (fee, outcome) = execute(&vm, height, &staker, deposit)?;
        assert!(matches!(outcome, BuiltinOutcome::Accepted(operations) if operations.len() == 4));
        assert_eq!(balance(&vm, owner)?, opening_balance - fee - MIN_DELEGATOR_STAKE);
        assert!(vm.finalize_store().contains_mapping_confirmed(&state.program, &"account".parse()?)?);
        assert_eq!(state.bond(&staker_key)?.context("Missing legacy bond")?.validator, validator_address);
        assert_eq!(state.bond(&staker_key)?.context("Missing legacy bond")?.amount, 2 * MIN_DELEGATOR_STAKE);
        assert_eq!(state.amount("delegated", &validator_key)?, Some(MIN_VALIDATOR_STAKE + 2 * MIN_DELEGATOR_STAKE));
        assert_eq!(state.staking_count(DELEGATOR_COUNT_KEY)?, 1);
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
        let state = TestStake::new(vm.finalize_store())?;
        let deposit = BuiltinAction::BondPublic {
            validator: BuiltinAddress::Transparent(validator.address()?),
            withdrawal: destination,
            amount: 2 * MIN_DELEGATOR_STAKE,
        };
        accept(&vm, height, &staker, deposit)?;

        let partial =
            BuiltinAction::UnbondPublic { staker: BuiltinAddress::Legacy(staker_address), amount: MIN_DELEGATOR_STAKE };
        decline(&vm, height, &staker, partial.clone())?;
        decline(&vm, height, &recipient, BuiltinAction::UnbondPublic {
            staker: BuiltinAddress::Legacy(staker_address),
            amount: u64::MAX,
        })?;
        assert!(state.unbond(&staker_key)?.is_none());
        accept(&vm, height, &recipient, partial)?;
        assert_eq!(state.bond(&staker_key)?.context("Missing residual bond")?.amount, MIN_DELEGATOR_STAKE);
        let claim = BuiltinAction::ClaimUnbondPublic { staker: BuiltinAddress::Legacy(staker_address) };
        let payout_height = height + UNBONDING_DELAY;
        decline(&vm, payout_height - 1, &claimer, claim.clone())?;
        let opening = balance(&vm, destination)?;
        let staker_balance = balance(&vm, owner)?;
        accept(&vm, payout_height, &claimer, claim.clone())?;
        assert_eq!(balance(&vm, destination)?, opening + MIN_DELEGATOR_STAKE);
        assert_eq!(balance(&vm, owner)?, staker_balance);
        assert_eq!(state.withdrawal_for_staker(&staker_key, owner)?, Some(destination));
        decline(&vm, payout_height, &claimer, claim.clone())?;
        assert_eq!(balance(&vm, destination)?, opening + MIN_DELEGATOR_STAKE);

        accept(&vm, payout_height, &recipient, BuiltinAction::UnbondPublic {
            staker: BuiltinAddress::Legacy(staker_address),
            amount: 1,
        })?;
        assert!(state.bond(&staker_key)?.is_none());
        assert_eq!(state.unbond(&staker_key)?.context("Missing final unbond")?.amount, MIN_DELEGATOR_STAKE);
        assert_eq!(state.staking_count(DELEGATOR_COUNT_KEY)?, 0);
        decline(&vm, payout_height, &staker, BuiltinAction::BondPublic {
            validator: BuiltinAddress::Transparent(validator.address()?),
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
            validator: BuiltinAddress::Transparent(validator_address),
            withdrawal: BuiltinAddress::Transparent(transparent_staker.address()?),
            amount: 2 * MIN_DELEGATOR_STAKE,
        })?;
        let self_bond = MIN_VALIDATOR_STAKE - 2 * MIN_DELEGATOR_STAKE;
        register(&vm, height, &validator, &validator_withdrawal, self_bond)?;
        accept(&vm, height, &staker, BuiltinAction::BondPublic {
            validator: BuiltinAddress::Transparent(validator_address),
            withdrawal: recipient,
            amount: MIN_DELEGATOR_STAKE,
        })?;
        accept(&vm, height, &validator_withdrawal, BuiltinAction::UnbondPublic {
            staker: BuiltinAddress::Transparent(validator_address),
            amount: MIN_BOND_CALL,
        })?;

        let mut state = TestStake::new(vm.finalize_store())?;
        let owner = staker.builtin_address()?;
        let staker_key = mixed_staker_key(owner)?;
        let validator_key = t_key(&validator_address);
        assert!(state.validator(&validator_key)?.is_some());
        let exit = BuiltinAction::UnbondPublic { staker: BuiltinAddress::Legacy(staker.legacy_address()?), amount: 0 };
        decline(&vm, height, &validator, exit.clone())?;
        let validator_pending = state.unbond(&validator_key)?.context("Missing partial validator unbond")?;
        state.write_unbond(&validator_key, NativeUnbond { amount: u64::MAX, ..validator_pending })?;
        decline(&vm, height + 1, &validator_withdrawal, exit.clone())?;
        assert!(state.validator(&validator_key)?.is_some());
        assert_eq!(state.bond(&staker_key)?.context("Missing legacy bond")?.amount, MIN_DELEGATOR_STAKE);
        assert!(state.unbond(&staker_key)?.is_none());
        assert_eq!(
            state.amount("delegated", &validator_key)?,
            Some(MIN_VALIDATOR_STAKE + MIN_DELEGATOR_STAKE - MIN_BOND_CALL)
        );
        assert_eq!(state.staking_count(DELEGATOR_COUNT_KEY)?, 2);
        assert_eq!(state.staking_count(COMMITTEE_COUNT_KEY)?, 1);
        state.write_unbond(&validator_key, validator_pending)?;
        assert_eq!(accept(&vm, height + 1, &validator_withdrawal, exit)?.len(), 10);
        assert!(state.bond(&staker_key)?.is_none());
        assert!(state.validator(&validator_key)?.is_none());
        assert_eq!(state.amount("delegated", &validator_key)?, Some(2 * MIN_DELEGATOR_STAKE));
        assert_eq!(state.staking_count(COMMITTEE_COUNT_KEY)?, 0);
        assert_eq!(state.staking_count(DELEGATOR_COUNT_KEY)?, 1);
        let pending = state.unbond(&validator_key)?.context("Missing validator exit")?;
        assert_eq!(pending.amount, self_bond);
        assert_eq!(pending.maturity, height + 1 + UNBONDING_DELAY);
        let claim = BuiltinAction::ClaimUnbondPublic { staker: BuiltinAddress::Legacy(staker.legacy_address()?) };
        let payer_balance = balance(&vm, owner)?;
        let (fee, outcome) = execute(&vm, pending.maturity, &staker, claim.clone())?;
        assert!(matches!(outcome, BuiltinOutcome::Accepted(operations) if operations.len() == 4));
        assert_eq!(balance(&vm, recipient)?, MIN_DELEGATOR_STAKE);
        assert_eq!(balance(&vm, owner)?, payer_balance - fee);
        decline(&vm, pending.maturity + 1, &staker, claim)?;
        assert_eq!(balance(&vm, recipient)?, MIN_DELEGATOR_STAKE);
        Ok(())
    }

    #[test]
    fn test_legacy_delegation_conflicting_positions() -> Result<()> {
        let (vm, height, validator, validator_withdrawal) = legacy_delegation_vm()?;
        register(&vm, height, &validator, &validator_withdrawal, MIN_VALIDATOR_STAKE)?;
        let staker = TestSigner::legacy(405)?;
        fund(&vm, &staker)?;
        let owner = staker.builtin_address()?;
        let key = mixed_staker_key(owner)?;
        let old_key = Plaintext::from(Literal::Address(staker.legacy_address()?));
        let mut state = TestStake::new(vm.finalize_store())?;
        let validator_address = validator.address()?;
        let deposit = BuiltinAction::BondPublic {
            validator: BuiltinAddress::Transparent(validator_address),
            withdrawal: owner,
            amount: MIN_DELEGATOR_STAKE,
        };
        let credits = ProgramID::credits();
        let store = vm.finalize_store();
        assert_eq!(key, old_key);
        state.write_pair("bonded", &key, [
            ("validator", old_key.clone()),
            ("microcredits", amount_value(MIN_VALIDATOR_STAKE)),
        ])?;
        decline(&vm, height, &staker, deposit.clone())?;
        assert!(matches!(
            state.pair("bonded", &key, ["validator", "microcredits"])?,
            Some((Plaintext::Literal(Literal::Address(_), _), _))
        ));
        store.remove_key_value(credits, "bonded".parse()?, &key)?;
        state.write_unbond(&key, NativeUnbond { amount: MIN_BOND_CALL, maturity: height + 1 })?;
        state.write("withdraw", &key, old_key.clone())?;
        accept(&vm, height, &staker, deposit.clone())?;
        assert_eq!(state.bond(&key)?.context("Missing new position")?.amount, MIN_DELEGATOR_STAKE);
        assert!(state.unbond(&key)?.is_some());
        accept(&vm, height + 1, &staker, BuiltinAction::ClaimUnbondPublic {
            staker: BuiltinAddress::Legacy(staker.legacy_address()?),
        })?;
        assert!(state.unbond(&key)?.is_none());
        assert_eq!(state.withdrawal_for_staker(&key, owner)?, Some(owner));
        accept(&vm, height + 1, &staker, deposit)?;
        assert_eq!(state.bond(&key)?.context("Missing top-up")?.amount, 2 * MIN_DELEGATOR_STAKE);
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
        let state = TestStake::new(vm.finalize_store())?;
        let validator_address = validator.address()?;
        let deposit = |withdrawal, amount| BuiltinAction::BondPublic {
            validator: BuiltinAddress::Transparent(validator_address),
            withdrawal,
            amount,
        };
        decline(&vm, height, &staker, deposit(owner, MIN_DELEGATOR_STAKE - 1))?;
        decline(&vm, height, &staker, deposit(owner, 2 * MIN_VALIDATOR_STAKE))?;
        assert!(state.withdrawal_for_staker(&key, owner)?.is_none());

        vm.finalize_store().update_key_value(
            ProgramID::credits(),
            "metadata".parse()?,
            DELEGATOR_COUNT_KEY.parse()?,
            Value::from(Literal::U32(U32::new(MAX_DELEGATORS - 1))),
        )?;
        accept(&vm, height, &staker, deposit(owner, MIN_DELEGATOR_STAKE))?;
        let newcomer_address = newcomer.builtin_address()?;
        decline(&vm, height, &newcomer, deposit(newcomer_address, MIN_DELEGATOR_STAKE))?;
        accept(&vm, height, &validator, BuiltinAction::SetValidatorState { is_open: false })?;
        let before = balance(&vm, owner)?;
        assert!(execute(&vm, height, &staker, deposit(owner, MIN_BOND_CALL - 1)).is_err());
        assert_eq!(balance(&vm, owner)?, before);
        decline(&vm, height, &staker, deposit(newcomer_address, MIN_BOND_CALL))?;
        accept(&vm, height, &staker, deposit(owner, MIN_BOND_CALL))?;
        assert_eq!(state.bond(&key)?.context("Missing topped-up bond")?.amount, MIN_DELEGATOR_STAKE + MIN_BOND_CALL);
        assert_eq!(state.staking_count(DELEGATOR_COUNT_KEY)?, MAX_DELEGATORS);

        accept(&vm, height, &staker, BuiltinAction::UnbondPublic {
            staker: BuiltinAddress::Legacy(staker.legacy_address()?),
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
        let state = TestStake::new(vm.finalize_store())?;
        let staker_address = staker.legacy_address()?;
        let deposit = BuiltinAction::BondPublic {
            validator: BuiltinAddress::Transparent(validator.address()?),
            withdrawal: destination,
            amount: MIN_DELEGATOR_STAKE,
        };
        assert!(matches!(execute(&vm, height, &staker, deposit.clone())?.1, BuiltinOutcome::UnpayableFee));
        assert!(state.withdrawal_for_staker(&staker_key, owner)?.is_none());
        fund(&vm, &staker)?;
        fund(&vm, &claimer)?;
        accept(&vm, height, &staker, deposit)?;
        accept(&vm, height, &claimer, BuiltinAction::UnbondPublic {
            staker: BuiltinAddress::Legacy(staker_address),
            amount: MIN_DELEGATOR_STAKE,
        })?;

        let claim = BuiltinAction::ClaimUnbondPublic { staker: BuiltinAddress::Legacy(staker_address) };
        let maturity = height + UNBONDING_DELAY;
        set_balance(&vm, destination, u64::MAX)?;
        decline(&vm, maturity, &claimer, claim.clone())?;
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
    fn test_shared_credits_schema() -> Result<()> {
        let program = Program::<CurrentNetwork>::credits()?;
        for name in ["account", "bonded", "unbonding", "committee", "delegated", "withdraw", "metadata"] {
            let mapping = program.get_mapping(&name.parse()?)?;
            assert_eq!(mapping.key().plaintext_type(), &"address".parse()?);
        }
        for name in ["z_notes", "z_frontier", "z_roots", "z_spent", "z_metadata"] {
            assert_eq!(
                program.mappings().contains_key(&name.parse::<Identifier<CurrentNetwork>>()?),
                CurrentNetwork::CREDITS_Z_ACTIVATION_HEIGHT.is_some()
            );
        }
        assert_eq!(program, Program::from_str(&program.to_string())?);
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
        let validator_address = validator.address()?;
        let staker_address = staker.address()?;
        let validator_key = t_key(&validator_address);
        let staker_key = t_key(&staker_address);
        let newcomer_key = t_key(&newcomer.address()?);
        for signer in [&validator, &validator_withdrawal, &staker, &newcomer] {
            fund(&vm, signer)?;
        }
        let state = TestStake::new(vm.finalize_store())?;

        let deposit = BuiltinAction::BondPublic {
            validator: BuiltinAddress::Transparent(validator_address),
            withdrawal: BuiltinAddress::Transparent(staker_withdrawal.address()?),
            amount: MIN_VALIDATOR_STAKE - MIN_VALIDATOR_SELF_STAKE,
        };
        let transfer = BuiltinAction::Transfer { recipient: BuiltinAddress::Transparent(staker_address), amount: 0 };
        assert_eq!(accept(&vm, height - 1, &staker, transfer)?.len(), 3);
        let staker_balance = state.amount_at(ProgramID::credits(), "account", &staker_key)?;
        assert!(execute(&vm, height - 1, &staker, deposit.clone()).is_err());
        assert_eq!(state.amount_at(ProgramID::credits(), "account", &staker_key)?, staker_balance);
        decline(&vm, height, &staker, BuiltinAction::BondPublic {
            amount: MIN_BOND_CALL,
            validator: BuiltinAddress::Transparent(validator_address),
            withdrawal: BuiltinAddress::Transparent(staker_withdrawal.address()?),
        })?;
        assert!(state.withdrawal(&staker_key)?.is_none());
        assert_eq!(state.staking_count(DELEGATOR_COUNT_KEY)?, 0);
        assert_eq!(accept(&vm, height, &staker, deposit)?.len(), 6);
        assert!(state.validator(&validator_key)?.is_none());
        assert_eq!(state.staking_count(DELEGATOR_COUNT_KEY)?, 1);

        let register = BuiltinAction::BondValidator {
            withdrawal: BuiltinAddress::Transparent(validator_withdrawal.address()?),
            amount: MIN_VALIDATOR_SELF_STAKE,
            commission: 12,
        };
        decline(&vm, height, &staker, register.clone())?;
        assert!(
            execute(&vm, height, &validator, BuiltinAction::BondValidator {
                withdrawal: BuiltinAddress::Transparent(validator_address),
                amount: MIN_VALIDATOR_SELF_STAKE,
                commission: 12,
            })
            .is_err()
        );
        assert_eq!(accept(&vm, height, &validator, register)?.len(), 7);
        assert_eq!(state.staking_count(COMMITTEE_COUNT_KEY)?, 1);
        assert_eq!(state.amount("delegated", &validator_key)?, Some(MIN_VALIDATOR_STAKE));
        decline(&vm, height, &validator, BuiltinAction::BondValidator {
            withdrawal: BuiltinAddress::Transparent(validator_withdrawal.address()?),
            amount: MIN_BOND_CALL,
            commission: 13,
        })?;
        assert_eq!(state.validator(&validator_key)?.context("Missing validator")?.commission, 12);

        accept(&vm, height, &validator, BuiltinAction::SetValidatorState { is_open: false })?;
        decline(&vm, height, &newcomer, BuiltinAction::BondPublic {
            validator: BuiltinAddress::Transparent(validator_address),
            withdrawal: BuiltinAddress::Transparent(newcomer.address()?),
            amount: MIN_DELEGATOR_STAKE,
        })?;
        assert!(state.withdrawal(&newcomer_key)?.is_none());
        accept(&vm, height, &staker, BuiltinAction::BondPublic {
            validator: BuiltinAddress::Transparent(validator_address),
            withdrawal: BuiltinAddress::Transparent(staker_withdrawal.address()?),
            amount: MIN_BOND_CALL,
        })?;
        assert!(!state.validator(&validator_key)?.context("Missing validator")?.is_open);
        assert_eq!(state.staking_count(DELEGATOR_COUNT_KEY)?, 1);

        let exit = BuiltinAction::UnbondPublic { staker: BuiltinAddress::Transparent(staker_address), amount: 0 };
        decline(&vm, height, &staker, exit.clone())?;
        decline(&vm, height, &validator_withdrawal, BuiltinAction::UnbondPublic {
            staker: BuiltinAddress::Transparent(staker_address),
            amount: u64::MAX,
        })?;
        assert!(state.unbond(&staker_key)?.is_none());
        let operations = accept(&vm, height, &validator_withdrawal, exit)?;
        assert_eq!(operations.len(), 10);
        assert!(state.bond(&staker_key)?.is_none());
        assert!(state.validator(&validator_key)?.is_none());
        assert_eq!(state.amount("delegated", &validator_key)?, Some(0));
        assert_eq!(state.staking_count(COMMITTEE_COUNT_KEY)?, 0);
        assert_eq!(state.staking_count(DELEGATOR_COUNT_KEY)?, 0);
        let unstaked = state.unbond(&staker_key)?.context("Missing delegator unbond")?;
        assert_eq!(unstaked.amount, MIN_VALIDATOR_STAKE - MIN_VALIDATOR_SELF_STAKE + MIN_BOND_CALL);
        assert_eq!(unstaked.maturity, height + UNBONDING_DELAY);
        assert_eq!(state.unbond(&validator_key)?.context("Missing validator unbond")?.amount, MIN_VALIDATOR_SELF_STAKE);

        let claim = BuiltinAction::ClaimUnbondPublic { staker: BuiltinAddress::Transparent(staker_address) };
        decline(&vm, unstaked.maturity - 1, &newcomer, claim.clone())?;
        accept(&vm, unstaked.maturity, &newcomer, claim)?;
        let withdrawal_key = t_key(&staker_withdrawal.address()?);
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
        let state = TestStake::new(vm.finalize_store())?;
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
        let register = BuiltinAction::BondValidator {
            withdrawal: BuiltinAddress::Transparent(third_party.address()?),
            amount: initial_bond,
            commission: 4,
        };
        assert!(execute(&vm, height - 1, &validator, register.clone()).is_err());
        assert_eq!(
            state.amount_at(ProgramID::credits(), "account", &t_key(&validator_address))?,
            Some(2 * MIN_VALIDATOR_STAKE)
        );
        decline(&vm, height, &validator, register.clone())?;
        store.remove_key_value(legacy, "committee".parse()?, &legacy_keys[0])?;
        accept(&vm, height, &validator, register)?;

        let legacy_count_key = DELEGATOR_COUNT_KEY.parse::<Plaintext<CurrentNetwork>>()?;
        let legacy_metadata = "metadata".parse()?;
        store.update_key_value(
            legacy,
            legacy_metadata,
            legacy_count_key.clone(),
            Value::from(Plaintext::from(Literal::U32(U32::new(MAX_DELEGATORS)))),
        )?;
        let deposit = BuiltinAction::BondPublic {
            validator: BuiltinAddress::Transparent(validator_address),
            withdrawal: BuiltinAddress::Transparent(staker_address),
            amount: 2 * MIN_DELEGATOR_STAKE,
        };
        decline(&vm, height, &staker, deposit.clone())?;
        assert!(state.withdrawal(&t_key(&staker_address))?.is_none());
        store.remove_key_value(legacy, legacy_metadata, &legacy_count_key)?;
        accept(&vm, height, &staker, deposit)?;

        accept(&vm, height, &staker, BuiltinAction::UnbondPublic {
            staker: BuiltinAddress::Transparent(staker_address),
            amount: MIN_DELEGATOR_STAKE,
        })?;
        let staker_key = t_key(&staker_address);
        assert_eq!(state.bond(&staker_key)?.context("Missing residual delegation")?.amount, MIN_DELEGATOR_STAKE);
        let pending = state.unbond(&staker_key)?.context("Missing partial unbond")?;
        assert_eq!(pending.amount, MIN_DELEGATOR_STAKE);
        let balance_before_claim =
            state.amount_at(ProgramID::credits(), "account", &staker_key)?.context("Missing staker balance")?;
        accept(&vm, pending.maturity, &third_party, BuiltinAction::ClaimUnbondPublic {
            staker: BuiltinAddress::Transparent(staker_address),
        })?;
        assert_eq!(
            state.amount_at(ProgramID::credits(), "account", &staker_key)?,
            Some(balance_before_claim + pending.amount)
        );
        assert_eq!(state.withdrawal(&staker_key)?, Some(staker_address));
        assert!(state.unbond(&staker_key)?.is_none());

        let validator_key = t_key(&validator_address);
        let validator_exit_height = pending.maturity + 1;
        accept(&vm, validator_exit_height, &third_party, BuiltinAction::UnbondPublic {
            staker: BuiltinAddress::Transparent(validator_address),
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
        let state = TestStake::new(vm.finalize_store())?;
        let payer_key = t_key(&payer.address()?);
        let initial = state.amount_at(ProgramID::credits(), "account", &payer_key)?;
        vm.finalize_store().update_key_value(
            ProgramID::credits(),
            "unbonding".parse()?,
            t_key(&staker),
            Value::from(amount_value(1)),
        )?;
        assert!(
            execute(&vm, height, &payer, BuiltinAction::ClaimUnbondPublic {
                staker: BuiltinAddress::Transparent(staker)
            })
            .is_err()
        );
        assert_eq!(state.amount_at(ProgramID::credits(), "account", &payer_key)?, initial);
        Ok(())
    }

    #[test]
    fn test_protocol_vote_mixed_committee() -> Result<()> {
        use console::account::{IdentitySignature, KemBinding, ValidatorIdentity, ValidatorSignature, ZSigningKey};
        use snarkvm_ledger_block::{ProofSwitchVote, ProofSystem};
        let (vm, height) = staking_vm()?;
        let store = vm.finalize_store();
        for name in [FREEZE_MAPPING, NONCE_MAPPING] {
            store.initialize_mapping(protocol_controls_program_id(), name.parse()?)?;
        }
        let validators =
            [TestSigner::legacy(54)?, TestSigner::ml_dsa(55), TestSigner::p521(56)?, TestSigner::legacy(57)?];
        let mut state = TestStake::new(store)?;
        for voter in &validators {
            fund(&vm, voter)?;
            let key = mixed_staker_key(voter.builtin_address()?)?;
            state.write_validator(&key, NativeValidator { commission: 10, is_open: true })?;
            state.write("delegated", &key, amount_value(MIN_VALIDATOR_STAKE))?;
        }
        let build = |action, nonce| -> Result<ProtocolVote<CurrentNetwork>> {
            let vote = ProofSwitchVote {
                network_id: CurrentNetwork::ID,
                system: ProofSystem::Varuna,
                action,
                nonce,
                expires: height + 10,
            };
            let fields = vote.to_fields::<CurrentNetwork>()?;
            let bytes = fields.to_bytes_le()?;
            let mut entries = Vec::new();
            for voter in &validators[..3] {
                let sig = match voter {
                    TestSigner::Legacy(k) => ValidatorSignature::Legacy(k.sign(&fields, &mut TestRng::fixed(534))?),
                    TestSigner::P521(k) => ValidatorSignature::Transparent(IdentitySignature::sign_vote(
                        ZSigningKey::P521(k),
                        KemBinding::NONE,
                        &bytes,
                    )?),
                    TestSigner::MlDsa(k) => ValidatorSignature::Transparent(IdentitySignature::sign_vote(
                        ZSigningKey::MlDsa65(k),
                        KemBinding::NONE,
                        &bytes,
                    )?),
                };
                entries.push((sig.identity()?, sig));
            }
            ProtocolVote::new(vote, entries)
        };
        let disable = build(1, 0)?;
        let enable = build(2, 1)?;
        let payer = &validators[3];
        assert!(vm.check_protocol_vote(&disable, height)?);
        assert!(!vm.check_protocol_vote(&disable, height + 10)?);
        assert!(!vm.check_protocol_vote(&enable, height)?);
        for mutation in 0..6 {
            let mut bad = disable.clone();
            match mutation {
                0 => {
                    bad.entries.pop();
                }
                1 => bad.entries.push(bad.entries[0].clone()),
                2 => bad.entries[0].0 = ValidatorIdentity::Legacy(payer.legacy_address()?),
                3 => bad.vote.network_id += 1,
                4 => bad.vote.action = 3,
                _ => bad.vote.expires += 1,
            }
            assert!(!vm.check_protocol_vote(&bad, height)?);
            decline(&vm, height, payer, BuiltinAction::ProtocolVote(Box::new(bad)))?;
        }
        let before = balance(&vm, payer.builtin_address()?)?;
        let execute_vote = |at, vote: ProtocolVote<CurrentNetwork>| {
            accept(&vm, at, payer, BuiltinAction::ProtocolVote(Box::new(vote)))
        };
        execute_vote(height, disable.clone())?;
        assert!(balance(&vm, payer.builtin_address()?)? < before);
        assert!(!vm.are_proofs_disabled_at(height)?);
        assert!(vm.are_proofs_disabled_at(height + 1)?);
        assert!(!vm.check_protocol_vote(&disable, height + 1)?);
        assert!(vm.check_protocol_vote(&enable, height + 1)?);
        execute_vote(height + 1, enable)?;
        assert!(!vm.are_proofs_disabled_at(height + 2)?);
        let height = height + 2;
        assert!(vm.check_protocol_vote(&build(1, 2)?, height)?);
        let builds = || vm.protocol_vote_committee_builds.load(std::sync::atomic::Ordering::Relaxed);
        let before = builds();
        atomic_batch_scope!(store, {
            let state = crate::vm::test_helpers::sample_finalize_state(height);
            let mut committee = None;
            for (action, nonce, expected) in [(1, 2, true), (1, 2, false), (2, 3, true)] {
                let signed = payer.sign(height, BuiltinAction::ProtocolVote(Box::new(build(action, nonce)?)))?;
                signed.verify()?;
                let outcome = vm.finalize_builtin_with_committee(&signed, state, &mut committee)?;
                assert_eq!(matches!(outcome, BuiltinOutcome::Accepted(_)), expected);
            }
            Ok(())
        })?;
        assert_eq!(builds(), before + 1);
        assert!(!vm.are_proofs_disabled_at(height + 1)?);
        assert!(vm.check_protocol_vote(&build(1, 4)?, height + 1)?);
        Ok(())
    }

    #[test]
    fn test_staking_admission() -> Result<()> {
        let legacy = TestSigner::legacy(117)?.builtin_address()?;
        let new = TestSigner::ml_dsa(119).builtin_address()?;
        for (signer, other) in [(legacy, new), (new, legacy)] {
            for (withdrawal, amount, commission, valid) in [
                (signer, MIN_BOND_CALL, 1, false),
                (other, MIN_BOND_CALL - 1, 0, false),
                (other, MIN_BOND_CALL, 101, false),
                (other, MIN_BOND_CALL, 100, true),
            ] {
                assert_eq!(
                    check_credits_inputs(signer, &BuiltinAction::BondValidator { withdrawal, amount, commission })
                        .is_ok(),
                    valid
                );
            }
            for (validator, amount, valid) in
                [(signer, MIN_BOND_CALL, false), (other, MIN_BOND_CALL - 1, false), (other, MIN_BOND_CALL, true)]
            {
                assert_eq!(
                    check_credits_inputs(signer, &BuiltinAction::BondPublic { validator, withdrawal: signer, amount })
                        .is_ok(),
                    valid
                );
            }
        }
        Ok(())
    }

    #[test]
    fn test_one_way_migration() -> Result<()> {
        let (vm, _, validator, other) = legacy_delegation_vm()?;
        let height = CurrentNetwork::ONE_WAY_TRANSFER_HEIGHT.context("Missing migration height")?;
        let legacy = TestSigner::legacy(45)?;
        fund(&vm, &legacy)?;
        let recipient = legacy.builtin_address()?;
        let destination = TestSigner::legacy(46)?.builtin_address()?;
        accept(&vm, height, &legacy, BuiltinAction::Transfer { recipient: destination, amount: MIN_BOND_CALL })?;
        assert_eq!(balance(&vm, destination)?, MIN_BOND_CALL);
        for signer in [&validator, &other] {
            let reverse = BuiltinAction::Transfer { recipient, amount: MIN_BOND_CALL };
            accept(&vm, height - 1, signer, reverse.clone())?;
            let before = balance(&vm, signer.builtin_address()?)?;
            assert!(execute(&vm, height, signer, reverse).is_err());
            assert_eq!(balance(&vm, signer.builtin_address()?)?, before);
            accept(&vm, height, &legacy, BuiltinAction::Transfer {
                recipient: signer.builtin_address()?,
                amount: MIN_BOND_CALL,
            })?;
        }
        accept(&vm, height, &validator, BuiltinAction::Transfer {
            recipient: other.builtin_address()?,
            amount: MIN_BOND_CALL,
        })?;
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
        assert!(matches!(self_transfer, BuiltinOutcome::Accepted(operations) if operations.len() == 3));
        let state = TestStake::new(store)?;
        assert_eq!(
            state.amount_at(ProgramID::credits(), "account", &t_key(&p521.address()?))?,
            Some(90 * MIN_BOND_CALL - transfer_fee - self_fee)
        );
        assert_eq!(
            state.amount_at(ProgramID::credits(), "account", &t_key(&ml_dsa.address()?))?,
            Some(9 * MIN_BOND_CALL - withdraw_fee)
        );
        assert_eq!(
            vm.builtin_balance(ProgramID::credits(), account, &legacy_account)?,
            legacy_opening - 99 * MIN_BOND_CALL - deposit.body.total_fee()?
        );
        Ok(())
    }
}
