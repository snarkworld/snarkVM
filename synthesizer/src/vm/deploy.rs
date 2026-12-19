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
use console::account::{KemBinding, TAddress, ZSigningKey};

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

    /// Upgrades a single-admin program with a separately funded public fee.
    /// Only the first handoff requires the departing administrator's key.
    pub fn deploy_with_identity_owner<R: Rng + CryptoRng>(
        &self,
        fee_payer: &PrivateKey<N>,
        previous: Option<&PrivateKey<N>>,
        signer: ZSigningKey<'_>,
        kem: KemBinding,
        program: &Program<N>,
        rng: &mut R,
    ) -> Result<Transaction<N>, VmDeployError> {
        self.deploy_inner(fee_payer, program, (None, 0), None, Some((previous, signer, kem)), rng)
    }

    fn deploy_inner<R: Rng + CryptoRng>(
        &self,
        private_key: &PrivateKey<N>,
        program: &Program<N>,
        fee: (Option<Record<N, Plaintext<N>>>, u64),
        query: Option<&dyn QueryTrait<N>>,
        authorization: Option<(Option<&PrivateKey<N>>, ZSigningKey<'_>, KemBinding)>,
        rng: &mut R,
    ) -> Result<Transaction<N>, VmDeployError> {
        let (fee_record, priority_fee_in_microcredits) = fee;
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
        let consensus_version = N::transaction_fee_version(query.current_block_height()?)?;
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
        if let Some((_, key, kem)) = authorization {
            deployment.set_program_owner_raw(None);
            deployment = deployment.with_identity_owner(Some(TAddress::from_signer(key, kem)))?;
        }
        // Compute the deployment ID.
        let deployment_id = deployment.to_deployment_id()?;
        // Construct the owner.
        let owner = if let Some((previous, key, kem)) = authorization {
            let genesis = self.block_store().get_block_hash(0)?.context("Missing genesis")?;
            let owner = ProgramOwner::authorize_identity(previous, key, kem, genesis, deployment_id, rng)?;
            self.check_upgrade_owner(&deployment, &owner, query.current_block_height()?.saturating_add(1))?;
            owner
        } else {
            ProgramOwner::new(private_key, deployment_id, rng)?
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
    /// Checks the persisted administrator even when the transaction verification cache is warm.
    pub(super) fn check_upgrade_owner(
        &self,
        deployment: &Deployment<N>,
        owner: &ProgramOwner<N>,
        height: u32,
    ) -> Result<()> {
        deployment.check_owner(owner)?;
        let Some(activation) = N::CREDITS_T_ACTIVATION_HEIGHT else { return Ok(()) };
        if deployment.version()? == DeploymentVersion::V3 {
            return Ok(());
        }
        let id = deployment.program_id();
        let store = self.transaction_store().deployment_store();
        let Some(edition) = store.get_latest_edition_for_program(id)? else {
            ensure!(deployment.identity_owner().is_none(), "An identity handoff requires an existing program");
            return Ok(());
        };
        // Amendments replace verification keys without changing the administrator.
        let admin = store.get_original_owner(id, edition)?.context("Missing current administrator")?;
        let ProgramOwner::Identity { genesis, previous, .. } = owner else {
            ensure!(admin.identity_owner().is_none(), "An identity administrator must sign this upgrade");
            if Stack::single_admin(deployment.program()).is_some_and(|a| matches!(a, Literal::Transparent(_))) {
                bail!("An identity guard requires an identity owner");
            }
            return Ok(());
        };
        ensure!(height >= activation, "Identity upgrades are inactive");
        ensure!(self.block_store().get_block_hash(0)? == Some(*genesis), "Incorrect identity upgrade genesis");
        ensure!(edition.checked_add(1) == Some(deployment.edition()), "Incorrect upgrade edition");
        ensure!(admin.legacy_address() == previous.map(|(a, _)| a), "Missing or incorrect departing administrator");
        if admin.identity_owner().is_some() {
            ensure!(admin.identity_owner() == owner.identity_owner(), "Incorrect identity administrator");
        }
        let original = self.transaction_store().get_latest_program(id)?.context("Missing prior program")?;
        ensure!(
            Stack::single_admin(&original) == Some(admin.address())
                && Stack::single_admin(deployment.program()) == Some(owner.address()),
            "Identity handoff requires matching single-admin constructors"
        );
        ensure!(owner.verify(deployment.to_deployment_id()?), "Invalid upgrade authorization");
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
