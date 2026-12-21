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
use console::account::{MlDsa65SigningKey, TAddress};

use snarkvm_synthesizer_error::*;

impl<N: Network, C: ConsensusStorage<N>> VM<N, C> {
    /// Returns a new deploy transaction.
    ///
    /// If a `fee_record` is provided, then a private fee will be included in the transaction;
    /// otherwise, a public fee will be included in the transaction.
    ///
    /// The `priority_fee_in_microcredits` is an additional fee **on top** of the deployment fee.
    pub fn deploy<R: Rng + CryptoRng>(
        &self,
        private_key: &PrivateKey<N>,
        program: &Program<N>,
        fee_record: Option<Record<N, Plaintext<N>>>,
        priority_fee_in_microcredits: u64,
        query: Option<&dyn QueryTrait<N>>,
        rng: &mut R,
    ) -> Result<Transaction<N>, VmDeployError> {
        self.deploy_inner(private_key, program, (fee_record, priority_fee_in_microcredits), query, None, rng)
    }

    /// Deploys or upgrades a program with the same account authorizing ownership and paying the fee.
    pub fn deploy_with_account<R: Rng + CryptoRng>(
        &self,
        owner: snarkvm_ledger_block::NoteAccount<'_, N>,
        key: &MlDsa65SigningKey,
        program: &Program<N>,
        priority: u64,
        rng: &mut R,
    ) -> Result<Transaction<N>> {
        let genesis = self.block_store().get_block_hash(0)?.context("Missing account genesis")?;
        let query = Query::VM(self.block_store().clone());
        let tx = self.deploy_account_with_query(
            owner,
            key,
            program,
            priority,
            (genesis, self.account_root()?, &query),
            rng,
        )?;
        if let Transaction::Deploy(_, _, owner, deployment, _) = &tx {
            self.check_program_alias(deployment, owner)?;
        }
        Ok(tx)
    }

    /// Constructs a wallet deployment against the caller's trusted chain and local program stack.
    pub fn deploy_account_with_query<R: Rng + CryptoRng>(
        &self,
        account: snarkvm_ledger_block::NoteAccount<'_, N>,
        key: &MlDsa65SigningKey,
        program: &Program<N>,
        priority: u64,
        (genesis, root, query): (N::BlockHash, Field<N>, &dyn QueryTrait<N>),
        rng: &mut R,
    ) -> Result<Transaction<N>> {
        let height = query.current_block_height()?;
        ensure!(N::CREDITS_ALIAS_FREEZE_HEIGHT.is_some_and(|freeze| height >= freeze), "Account deployments inactive");
        let identity = TAddress::from_ml_dsa_65_public_key(&key.public_key())?;
        ensure!(identity == account.destination.signing_identity(), "Incorrect deployment key");
        let mut deployment = self.deploy_raw(program, rng)?;
        deployment.set_program_checksum_raw(Some(program.to_checksum()));
        deployment.set_program_owner_raw(Some(account.owner));
        let deployment = deployment.with_alias_signer(Some(identity))?;
        let id = deployment.to_deployment_id()?;
        let owner = ProgramOwner::from_account(account.owner, key, genesis, *program.id(), id)?;
        let (base, _) = deployment_cost(&self.process, &deployment, N::CONSENSUS_VERSION(height)?)?;
        let fee = self.pay_account_fee(account, key, base, priority, id, genesis, root, query, rng)?;
        Transaction::from_deployment(owner, deployment, fee)
    }

    /// Upgrades a single-admin program using a separately funded public fee.
    /// Supply the original admin key only for the first paired edition.
    pub fn deploy_with_program_alias<R: Rng + CryptoRng>(
        &self,
        fee_payer: &PrivateKey<N>,
        admin: Option<&PrivateKey<N>>,
        key: &MlDsa65SigningKey,
        program: &Program<N>,
        rng: &mut R,
    ) -> Result<Transaction<N>, VmDeployError> {
        self.deploy_inner(fee_payer, program, (None, 0), None, Some((admin, key)), rng)
    }

    fn deploy_inner<R: Rng + CryptoRng>(
        &self,
        private_key: &PrivateKey<N>,
        program: &Program<N>,
        (fee_record, priority_fee_in_microcredits): (Option<Record<N, Plaintext<N>>>, u64),
        query: Option<&dyn QueryTrait<N>>,
        alias: Option<(Option<&PrivateKey<N>>, &MlDsa65SigningKey)>,
        rng: &mut R,
    ) -> Result<Transaction<N>, VmDeployError> {
        // Compute the deployment.
        let mut deployment = self.deploy_raw(program, rng)?;
        // Ensure the transaction is not empty.
        if deployment.program().functions().is_empty() {
            return Err(anyhow!("Attempted to create an empty transaction deployment").into());
        }
        // Get a default query if one is not provided.
        let query = match query {
            Some(q) => q,
            None => &Query::VM(self.block_store().clone()),
        };
        // If the `CONSENSUS_VERSION` is less than `V9`, unset the program checksum and the owner.
        // Otherwise, swap the default owner with the address of the private key.
        let consensus_version = N::CONSENSUS_VERSION(query.current_block_height()?)?;
        if consensus_version < ConsensusVersion::V9 {
            deployment.set_program_checksum_raw(None);
            deployment.set_program_owner_raw(None)
        } else {
            deployment.set_program_checksum_raw(Some(deployment.program().to_checksum()));
            deployment.set_program_owner_raw(Some(Address::try_from(private_key)?));
        }
        // Before V14: remove record verifying keys from the deployment.
        if consensus_version < ConsensusVersion::V14 {
            let record_names: Vec<_> = deployment.program().records().keys().cloned().collect();
            deployment.remove_verifying_keys(&record_names);
        }
        let (owner, deployment_id) = if let Some((admin, key)) = alias {
            let previous = self.previous_program_owner(program.id())?.context("Program must already be deployed")?;
            deployment.set_program_owner_raw(Some(previous.address()));
            deployment = deployment.with_alias_signer(Some(TAddress::from_ml_dsa_65_public_key(&key.public_key())?))?;
            let id = deployment.to_deployment_id()?;
            let owner = match admin {
                Some(legacy) => {
                    let genesis = self.block_store().get_block_hash(0)?.context("Missing genesis")?;
                    ProgramOwner::pair(legacy, key, genesis, *program.id(), id, rng)?
                }
                None => previous.authorize_upgrade(key, id)?,
            };
            self.check_program_alias(&deployment, &owner)?;
            (owner, id)
        } else {
            let id = deployment.to_deployment_id()?;
            (ProgramOwner::new(private_key, id, rng)?, id)
        };

        let (minimum_deployment_cost, _) = deployment_cost(&self.process, &deployment, consensus_version)?;
        // Authorize the fee.
        let fee_authorization = match fee_record {
            Some(record) => self.authorize_fee_private(
                private_key,
                record,
                minimum_deployment_cost,
                priority_fee_in_microcredits,
                deployment_id,
                rng,
            )?,
            None => self.authorize_fee_public(
                private_key,
                minimum_deployment_cost,
                priority_fee_in_microcredits,
                deployment_id,
                rng,
            )?,
        };
        // Compute the fee.
        let fee = self.execute_fee_authorization(fee_authorization, Some(query), rng)?;

        // Return the deploy transaction.
        Ok(Transaction::from_deployment(owner, deployment, fee)?)
    }
}

impl<N: Network, C: ConsensusStorage<N>> VM<N, C> {
    /// An amendment updates verification keys without assigning upgrade authority.
    fn previous_program_owner(&self, program: &ProgramID<N>) -> Result<Option<ProgramOwner<N>>> {
        let store = self.transaction_store().deployment_store();
        let Some(edition) = store.get_latest_edition_for_program(program)? else { return Ok(None) };
        Ok(Some(store.get_original_owner(program, edition)?.context("Missing previous program owner")?))
    }

    /// Checks the persisted admin and signing identity even on a transaction cache hit.
    pub(super) fn check_program_alias(&self, deployment: &Deployment<N>, owner: &ProgramOwner<N>) -> Result<()> {
        deployment.check_alias(owner)?;
        let Some(activation) = N::CREDITS_T_ACTIVATION_HEIGHT else { return Ok(()) };
        if deployment.version()? == DeploymentVersion::V3 {
            return Ok(());
        }
        let id = deployment.program_id();
        let previous = self.previous_program_owner(id)?;
        if let Some(previous) = previous.as_ref()
            && let Some(registered) = previous.alias_signer()?
        {
            ensure!(deployment.alias_signer() == Some(registered), "Registered program signer required");
        }
        if previous.as_ref().is_some_and(ProgramOwner::is_account) {
            ensure!(owner.is_account(), "Account program authorization required");
        }
        if !owner.is_account()
            && N::CREDITS_ALIAS_FREEZE_HEIGHT.is_some_and(|h| self.block_store().current_block_height() >= h)
        {
            let address = Plaintext::from(Literal::Address(owner.address()));
            let directory = "credits_t.aleo".parse()?;
            for mapping in ["aliases", "sharing_keys"] {
                ensure!(
                    self.finalize_store().get_value_confirmed(directory, mapping.parse()?, &address)?.is_none(),
                    "Registered accounts require account program authorization"
                );
            }
        }
        let Some((genesis, _)) = owner.alias_scope() else { return Ok(()) };
        let height = self.block_store().current_block_height().checked_add(1).context("Candidate height overflow")?;
        ensure!(height >= activation, "Program aliases are inactive");
        ensure!(self.block_store().get_block_hash(0)? == Some(genesis), "Incorrect program alias genesis");
        if owner.is_account() {
            ensure!(N::CREDITS_ALIAS_FREEZE_HEIGHT.is_some_and(|h| height > h), "Account deployments inactive");
            ensure!(previous.as_ref().is_none_or(|p| p.address() == owner.address()), "Incorrect program account");
            return Ok(());
        }
        let previous = previous.context("Program must already be deployed")?;
        ensure!(previous.address() == owner.address(), "Program admin mismatch");
        // Only the canonical single-admin constructor can opt into permanent key assignment.
        let original = self.transaction_store().get_latest_program(id)?.context("Missing previous program")?;
        let admin = Command::<N>::from_str(&format!("assert.eq program_owner {};", previous.address()))?;
        for program in [&original, deployment.program()] {
            ensure!(
                program.constructor().is_some_and(|c| c.commands() == std::slice::from_ref(&admin)),
                "Program alias requires the single-admin constructor"
            );
        }
        Ok(())
    }

    /// Returns a deployment for the given program.
    #[inline]
    pub(super) fn deploy_raw<R: Rng + CryptoRng>(
        &self,
        program: &Program<N>,
        rng: &mut R,
    ) -> Result<Deployment<N>, VmDeployError> {
        macro_rules! logic {
            ($process:expr, $network:path, $aleo:path) => {{
                // Prepare the program.
                let program = cast_ref!(&program as Program<$network>);
                // Compute the deployment.
                let deployment = $process.deploy::<$aleo, _>(program, rng)?;
                // Prepare the deployment.
                Ok(cast_ref!(deployment as Deployment<N>).clone())
            }};
        }

        // Compute the deployment.
        let timer = timing_span!("VM::deploy_raw").entered();
        let result = process!(self, logic);
        timing_event!("Compute the deployment");
        drop(timer);
        result
    }
}
