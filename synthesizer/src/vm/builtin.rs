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

use snarkvm_ledger_block::{BuiltinAddress, SignedBuiltin};
use snarkvm_ledger_store::atomic_batch_scope;

/// The protocol-owned program ID for native transparent credits.
pub const CREDITS_T_PROGRAM_ID: &str = "credits_t.aleo";

/// The maximum number of confirmed built-in calls in a block.
pub(super) const MAX_BUILTINS_PER_BLOCK: usize = 64;

const CREDITS_T_SCHEMA: &str = r"
program credits_t.aleo;

struct bond_state:
    validator as [u8; 33u32];
    microcredits as u64;

struct unbond_state:
    microcredits as u64;
    height as u32;

struct committee_state:
    is_open as boolean;
    commission as u8;

mapping account:
    key as [u8; 33u32].public;
    value as u64.public;

mapping bonded:
    key as [u8; 33u32].public;
    value as bond_state.public;

mapping unbonding:
    key as [u8; 33u32].public;
    value as unbond_state.public;

mapping committee:
    key as [u8; 33u32].public;
    value as committee_state.public;

mapping delegated:
    key as [u8; 33u32].public;
    value as u64.public;

mapping withdraw:
    key as [u8; 33u32].public;
    value as [u8; 33u32].public;

// The committee count is stored at 0u8 and the delegator count at 1u8.
mapping metadata:
    key as u8.public;
    value as u32.public;

mapping pool:
    key as u8.public;
    value as u64.public;
";

/// The outcome of applying an authorized native transaction in the block's speculative state.
pub(super) enum BuiltinOutcome<N: Network> {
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

    /// Creates the native mappings in schema order in the activation block.
    pub(super) fn initialize_credits_t_mappings(&self, height: u32) -> Result<Vec<FinalizeOperation<N>>> {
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

    /// Checks native calls against the current chain before the candidate enters block storage.
    pub(super) fn check_builtins_for_finalize(&self, height: u32, transactions: &Transactions<N>) -> Result<()> {
        Self::ensure_builtin_limit(transactions)?;
        for transaction in transactions.iter() {
            let transaction = transaction.transaction();
            Self::ensure_credits_t_namespace(transaction)?;
            if let Transaction::Builtin(id, signed) = transaction {
                ensure!(
                    !self.block_store().contains_transaction_id(id)?,
                    "Built-in transaction '{id}' already exists in the ledger"
                );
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
        ensure!(
            N::CREDITS_T_ACTIVATION_HEIGHT.is_some_and(|activation| height >= activation),
            "Native transparent credits are inactive at height {height}"
        );
        let body = &signed.body;
        ensure!(body.network == N::ID, "Invalid built-in network");
        ensure!(self.block_store().get_block_hash(0)? == Some(body.genesis), "Invalid built-in genesis");
        ensure!(height < body.expires_at, "Built-in transaction expired at height {}", body.expires_at);
        ensure!(
            self.block_store().find_block_height_from_state_root(body.state_root)?.is_some_and(|h| h < height),
            "Built-in transaction references an unknown canonical state root"
        );
        ensure!(*transaction.id() == transaction.to_root()?, "Incorrect built-in transaction ID");
        Self::builtin_fee(signed)?;
        signed.verify()
    }

    /// Returns the checked native fee for a signed intent.
    pub(super) fn builtin_fee(signed: &SignedBuiltin<N>) -> Result<u64> {
        let body = &signed.body;
        ensure!(body.base_fee >= body.minimum_base_fee()?, "Insufficient base fee for built-in transaction");
        body.total_fee()
    }

    fn builtin_account(address: &BuiltinAddress<N>) -> Result<(ProgramID<N>, Plaintext<N>)> {
        match address {
            BuiltinAddress::Legacy(address) => Ok((ProgramID::credits(), Plaintext::from(Literal::Address(*address)))),
            BuiltinAddress::Transparent(address) => {
                let key = address.as_bytes().iter().map(|&byte| Plaintext::from(Literal::U8(U8::new(byte)))).collect();
                Ok((ProgramID::from_str(CREDITS_T_PROGRAM_ID)?, Plaintext::Array(key, OnceLock::new())))
            }
        }
    }

    fn builtin_balance(&self, program: ProgramID<N>, account: Identifier<N>, key: &Plaintext<N>) -> Result<u64> {
        match self.finalize_store().get_value_speculative(program, account, key)? {
            None => Ok(0),
            Some(Value::Plaintext(Plaintext::Literal(Literal::U64(balance), _))) => Ok(*balance),
            Some(_) => bail!("Invalid built-in balance in '{program}/{account}'"),
        }
    }

    pub(super) fn builtin_rejection_reason(signed: &SignedBuiltin<N>) -> Result<RejectedReason<N>> {
        let function = match (&signed.body.signer, &signed.body.recipient) {
            (BuiltinAddress::Legacy(_), _) => "transfer_in",
            (_, BuiltinAddress::Legacy(_)) => "transfer_out",
            _ => "transfer",
        };
        Ok(RejectedReason::VM(Some((ProgramID::from_str(CREDITS_T_PROGRAM_ID)?, 0)), Some(function.parse()?)))
    }

    /// Debits the fee, then applies the transfer within a nested atomic scope.
    pub(super) fn finalize_builtin(&self, signed: &SignedBuiltin<N>) -> Result<BuiltinOutcome<N>> {
        let body = &signed.body;
        let account = Identifier::from_str("account")?;
        let (payer_program, payer_key) = Self::builtin_account(&body.signer)?;
        let payer_balance = self.builtin_balance(payer_program, account, &payer_key)?;
        let Some(balance_after_fee) = payer_balance.checked_sub(Self::builtin_fee(signed)?) else {
            return Ok(BuiltinOutcome::UnpayableFee);
        };

        let store = self.finalize_store();
        let balance = |amount| Value::from(Plaintext::from(Literal::U64(U64::new(amount))));
        let fee_operation =
            store.update_key_value(payer_program, account, payer_key.clone(), balance(balance_after_fee))?;
        let Some(debit) = balance_after_fee.checked_sub(body.amount) else {
            return Ok(BuiltinOutcome::Rejected(fee_operation));
        };
        let (recipient_program, recipient_key) = Self::builtin_account(&body.recipient)?;
        if payer_program == recipient_program && payer_key == recipient_key {
            return Ok(BuiltinOutcome::Accepted(vec![fee_operation]));
        }
        let recipient_balance = self.builtin_balance(recipient_program, account, &recipient_key)?;
        let Some(credit) = recipient_balance.checked_add(body.amount) else {
            return Ok(BuiltinOutcome::Rejected(fee_operation));
        };
        let operations = atomic_batch_scope!(store, {
            let debit = store.update_key_value(payer_program, account, payer_key, balance(debit))?;
            let credit = store.update_key_value(recipient_program, account, recipient_key, balance(credit))?;
            Ok(vec![fee_operation, debit, credit])
        })?;
        Ok(BuiltinOutcome::Accepted(operations))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::test_helpers::{CurrentNetwork, LedgerType};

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
            "account",
            "bonded",
            "unbonding",
            "committee",
            "delegated",
            "withdraw",
            "metadata",
            "pool"
        ]);
        assert_eq!(program, Program::from_str(&program.to_string())?);
        Ok(())
    }
}
