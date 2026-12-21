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

mod bytes;
mod serialize;
mod string;

use crate::{Transaction, Transition};
use console::{account::Field, network::prelude::*, program::ProgramID};
use snarkvm_synthesizer_snark::Proof;
pub use snarkvm_synthesizer_snark::{HistoricalRecord, LegacySigner};

use anyhow::Context;
use indexmap::IndexMap;

use crate::NoteAccount;
use console::{
    account::{AccountNote, Address, AliasRegistry, MlDsa65SigningKey, RecordDecryptionKey, TAddress, ZAddress},
    network::MerklePath,
    program::{Identifier, Plaintext, Record},
};

const VIEW_DOMAIN: &str = "aleo/pq/program-view/v1";
type Encapsulation = Box<[u8; 1088]>;
type OpenedRecord<N> = (Record<N, Plaintext<N>>, Field<N>);
type ScannedRecord<N> = (Field<N>, Record<N, Plaintext<N>>, Field<N>);

/// Wallet material in local record input order. Neither form is sent to validators.
#[derive(Clone, Copy)]
pub enum AccountInput<'a, N: Network> {
    Current(Field<N>),
    Historical(&'a HistoricalRecord<N>),
}

/// Public data authenticated by the signing key of an ordinary account execution.
#[derive(Clone, PartialEq, Eq)]
pub struct AccountExecution<N: Network> {
    pub genesis: N::BlockHash,
    pub root: Field<N>,
    pub owner: Address<N>,
    pub edition: u16,
    pub checksum: Field<N>,
    public_key: Box<[u8; 1952]>,
    sharing: [u8; 64],
    deliveries: Vec<Encapsulation>,
    historical: Vec<Option<(Field<N>, Proof<N>)>>,
    signature: Box<[u8; 3309]>,
}

/// The private path and account fields used by the request and each record output.
pub struct AccountPath<N: Network> {
    pub leaf: [Field<N>; 7],
    pub migrated: bool,
    pub path: MerklePath<N, 32>,
}

pub struct AccountDelivery<N: Network> {
    pub recipient: AccountPath<N>,
    pub blind: Field<N>,
    pub context: Field<N>,
    pub view: Field<N>,
}

/// Local proving inputs. Only the encapsulations and sender's public identity travel with the execution.
pub struct AccountWitness<N: Network> {
    pub root: Field<N>,
    pub sender: AccountPath<N>,
    pub seals: Vec<Field<N>>,
    pub outputs: Vec<AccountDelivery<N>>,
}

impl<N: Network> AccountWitness<N> {
    pub const VIEW_DOMAIN: &'static str = VIEW_DOMAIN;

    pub fn sample(outputs: usize) -> Result<Self> {
        let leaf = [Field::zero(); 7];
        let tree = N::merkle_tree_psd::<32>(&[leaf.to_vec()])?;
        let path = tree.prove(0, &leaf.to_vec())?;
        let account = || AccountPath { leaf, migrated: true, path: path.clone() };
        let outputs = (0..outputs)
            .map(|_| AccountDelivery {
                recipient: account(),
                blind: Field::zero(),
                context: Field::zero(),
                view: Field::zero(),
            })
            .collect();
        Ok(Self { root: *tree.root(), sender: account(), seals: Vec::new(), outputs })
    }
}

impl<N: Network> AccountExecution<N> {
    pub fn signing_identity(&self) -> Result<TAddress> {
        TAddress::from_ml_dsa_65_public_key(self.public_key.as_slice())
    }

    fn leaf(&self) -> Result<Vec<Field<N>>> {
        let signer = TAddress::from_ml_dsa_65_public_key(self.public_key.as_slice())?;
        AliasRegistry::<N>::migration_leaf(self.genesis, self.owner, signer, self.sharing)
    }

    pub fn public_inputs(&self) -> Result<Vec<N::Field>> {
        let mut fields = vec![*self.root, *N::hash_psd8(&self.leaf()?)?];
        fields.extend(self.historical.iter().map(|cert| cert.as_ref().map_or(N::Field::zero(), |(seal, _)| **seal)));
        for kem in &self.deliveries {
            fields.push(*N::hash_bhp1024(&kem.as_slice().to_bits_le())?);
        }
        Ok(fields)
    }

    pub fn prepare<R: Rng + CryptoRng>(
        genesis: N::BlockHash,
        root: Field<N>,
        sender: NoteAccount<'_, N>,
        key: &MlDsa65SigningKey,
        edition: u16,
        checksum: Field<N>,
        recipients: &[NoteAccount<'_, N>],
        rng: &mut R,
    ) -> Result<(Self, AccountWitness<N>)> {
        ensure!(
            N::CREDITS_ALIAS_FREEZE_HEIGHT.is_some() && recipients.len() <= N::MAX_OUTPUTS,
            "Invalid account request"
        );
        let public_key = Box::new(key.public_key());
        ensure!(
            TAddress::from_ml_dsa_65_public_key(public_key.as_slice())? == sender.destination.signing_identity(),
            "Incorrect account signing key"
        );
        let empty = AccountWitness::sample(0)?;
        let path = |account: NoteAccount<'_, N>| -> Result<_> {
            account.check(genesis, root)?;
            let leaf = AliasRegistry::<N>::migration_leaf(
                genesis,
                account.owner,
                account.destination.signing_identity(),
                account.destination.sharing_digest(),
            )?
            .try_into()
            .map_err(|_| anyhow!("Invalid account leaf"))?;
            Ok(AccountPath {
                leaf,
                migrated: account.path.is_some(),
                path: account.path.unwrap_or(&empty.sender.path).clone(),
            })
        };
        let mut witness = AccountWitness {
            root,
            sender: path(sender)?,
            seals: Vec::new(),
            outputs: Vec::with_capacity(recipients.len()),
        };
        let mut deliveries = Vec::with_capacity(recipients.len());
        for &recipient in recipients {
            let account = path(recipient)?;
            let (kem, blind) =
                AccountNote::<N>::encapsulate_record(genesis, recipient.owner, recipient.destination, rng)?;
            let context = N::hash_bhp1024(&kem.as_slice().to_bits_le())?;
            let view = Self::view(&account.leaf, context, blind)?;
            witness.outputs.push(AccountDelivery { recipient: account, blind, context, view });
            deliveries.push(kem);
        }
        Ok((
            Self {
                genesis,
                root,
                owner: sender.owner,
                edition,
                checksum,
                public_key,
                sharing: sender.destination.sharing_digest(),
                deliveries,
                historical: Vec::new(),
                signature: Box::new([0; 3309]),
            },
            witness,
        ))
    }

    /// Binds the proof for each historical input to its record position.
    pub fn bind_record_inputs(
        &mut self,
        witness: &mut AccountWitness<N>,
        request: &mut console::program::Request<N>,
        types: &[console::program::ValueType<N>],
        openings: &[AccountInput<'_, N>],
    ) -> Result<()> {
        use console::program::{Value, ValueType};
        ensure!(types.len() == request.inputs().len() && self.historical.is_empty(), "Invalid input list");
        let mut openings = openings.iter();
        for (index, ty) in types.iter().enumerate() {
            let ValueType::Record(name) = ty else { continue };
            let certificate = match openings.next().context("Missing record opening")? {
                AccountInput::Current(_) => None,
                AccountInput::Historical(ticket) => {
                    ensure!(witness.sender.migrated, "Historical spend requires migration");
                    let Value::Record(record) = &request.inputs()[index] else { bail!("Expected a record") };
                    let (input, seal, proof) = ticket.open(self.owner, request.program_id(), name, record)?;
                    request.set_historical_input(index, input)?;
                    Some((seal, proof))
                }
            };
            witness.seals.push(certificate.as_ref().map_or(Field::zero(), |(seal, _)| *seal));
            self.historical.push(certificate);
        }
        ensure!(openings.next().is_none(), "Extra record opening");
        Ok(())
    }

    pub fn verify_historical_inputs(&self) -> Result<()> {
        for (seal, proof) in self.historical.iter().flatten() {
            HistoricalRecord::verify(*seal, proof)?;
        }
        Ok(())
    }

    fn view(leaf: &[Field<N>], context: Field<N>, blind: Field<N>) -> Result<Field<N>> {
        let mut material = vec![Field::new_domain_separator(VIEW_DOMAIN), blind, context];
        material.extend_from_slice(leaf);
        N::hash_psd8(&material)
    }

    fn fee_intent(&self, fee: &crate::Fee<N>) -> Result<Vec<u8>> {
        ensure!(
            N::CREDITS_ALIAS_FREEZE_HEIGHT.is_some()
                && fee.is_fee_public()
                && self.deliveries.is_empty()
                && self.historical.is_empty(),
            "Invalid account fee"
        );
        ensure!(fee.payer() == Some(self.owner), "Incorrect account fee payer");
        let mut bytes = b"aleo/pq/fee-public/v1".to_vec();
        self.write_header(&mut bytes)?;
        fee.global_state_root().write_le(&mut bytes)?;
        fee.transition().write_le(&mut bytes)?;
        fee.proof().context("Missing account fee proof")?.write_le(&mut bytes)?;
        Ok(bytes)
    }

    pub(super) fn sign_fee(&mut self, fee: &crate::Fee<N>, key: &MlDsa65SigningKey) -> Result<()> {
        ensure!(key.public_key() == *self.public_key, "Wrong fee key");
        *self.signature = key.sign_owner_action::<N>(self.genesis, &self.fee_intent(fee)?)?;
        Ok(())
    }

    pub(super) fn verify_fee(&self, fee: &crate::Fee<N>) -> Result<()> {
        TAddress::from_ml_dsa_65_public_key(self.public_key.as_slice())?.verify_owner_action::<N>(
            self.genesis,
            self.public_key.as_slice(),
            &self.fee_intent(fee)?,
            self.signature.as_slice(),
        )
    }

    fn intent(&self, execution: &Execution<N>) -> Result<Vec<u8>> {
        ensure!(execution.len() == 1 && execution.proof().is_some(), "Expected one proved transition");
        let t = execution.peek()?;
        ensure!(t.serial_numbers().count() == self.historical.len(), "Wrong number of record inputs");
        ensure!(
            t.commitments().count() == self.deliveries.len() && t.records().count() == self.deliveries.len(),
            "Wrong account delivery count"
        );
        let mut bytes = b"aleo/pq/execute-proof/v1".to_vec();
        self.write_header(&mut bytes)?;
        execution.global_state_root.write_le(&mut bytes)?;
        t.write_le(&mut bytes)?;
        execution.proof.as_ref().context("Missing execution proof")?.write_le(&mut bytes)?;
        Ok(bytes)
    }
}

impl<N: Network> Execution<N> {
    pub fn account(&self) -> Option<&AccountExecution<N>> {
        self.account.as_deref()
    }

    pub fn legacy_signer(&self) -> Option<&LegacySigner<N>> {
        self.legacy.as_deref()
    }

    pub fn attach_legacy_signer(&mut self, binding: LegacySigner<N>) -> Result<()> {
        ensure!(N::CREDITS_ALIAS_FREEZE_HEIGHT.is_some() && self.proof.is_some(), "Legacy signer proof disabled");
        ensure!(self.account.is_none() && self.legacy.is_none(), "Duplicate execution authorization");
        self.legacy = Some(Box::new(binding));
        Ok(())
    }

    pub fn sign_account(mut self, mut account: AccountExecution<N>, key: &MlDsa65SigningKey) -> Result<Self> {
        ensure!(self.account.is_none() && key.public_key() == *account.public_key, "Wrong execution key");
        account.signature = Box::new(key.sign_owner_action::<N>(account.genesis, &account.intent(&self)?)?);
        self.attach_account(account)?;
        Ok(self)
    }

    fn attach_account(&mut self, account: AccountExecution<N>) -> Result<()> {
        ensure!(N::CREDITS_ALIAS_FREEZE_HEIGHT.is_some(), "Account executions disabled");
        ensure!(self.account.is_none() && self.legacy.is_none(), "Duplicate execution authorization");
        self.account = Some(Box::new(account));
        self.check_account_signature()
    }

    pub fn check_account_signature(&self) -> Result<()> {
        if let Some(account) = self.account() {
            let identity = TAddress::from_ml_dsa_65_public_key(account.public_key.as_slice())?;
            identity.verify_owner_action::<N>(
                account.genesis,
                account.public_key.as_slice(),
                &account.intent(self)?,
                account.signature.as_slice(),
            )?;
        }
        Ok(())
    }

    /// Scans a confirmed execution using the record names from the deployed function in output order.
    /// Ciphertexts for other recipients and invalid openings are omitted.
    pub fn scan_account_records(
        &self,
        owner: Address<N>,
        destination: &ZAddress,
        key: &RecordDecryptionKey,
        names: &[Identifier<N>],
    ) -> Result<Vec<ScannedRecord<N>>> {
        if self.account.is_none() {
            return Ok(Vec::new());
        }
        let transition = self.peek()?;
        ensure!(transition.records().count() == names.len(), "Incorrect record type count");
        let mut opened = Vec::new();
        for (index, (commitment, _)) in transition.records().enumerate() {
            if let Ok((record, view)) = self.open_account_record(index, names[index], owner, destination, key) {
                opened.push((*commitment, record, view));
            }
        }
        Ok(opened)
    }

    /// Opens a confirmed record by its ordinal among the transition's record outputs.
    pub fn open_account_record(
        &self,
        index: usize,
        name: Identifier<N>,
        owner: Address<N>,
        destination: &ZAddress,
        key: &RecordDecryptionKey,
    ) -> Result<OpenedRecord<N>> {
        let account = self.account().context("Missing account authorization")?;
        let t = self.peek()?;
        let kem = account.deliveries.get(index).context("Missing encapsulation")?;
        let (cm, cipher) = t.records().nth(index).context("Missing record")?;
        let blind = AccountNote::decapsulate_record(account.genesis, owner, destination, key, kem)?;
        let leaf = AliasRegistry::<N>::migration_leaf(
            account.genesis,
            owner,
            destination.signing_identity(),
            destination.sharing_digest(),
        )?;
        let view = AccountExecution::<N>::view(&leaf, N::hash_bhp1024(&kem.as_slice().to_bits_le())?, blind)?;
        let record = cipher.decrypt_symmetric_unchecked(&view)?;
        ensure!(
            **record.owner() == owner && record.account_commitment(t.program_id(), &name, &view)? == *cm,
            "Invalid program record opening"
        );
        Ok((record, view))
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Execution<N: Network> {
    /// The transitions.
    transitions: IndexMap<N::TransitionID, Transition<N>>,
    /// The global state root.
    global_state_root: N::StateRoot,
    /// The proof.
    proof: Option<Proof<N>>,
    account: Option<Box<AccountExecution<N>>>,
    legacy: Option<Box<LegacySigner<N>>>,
}

impl<N: Network> Execution<N> {
    /// Initialize a new `Execution` instance.
    pub fn new() -> Self {
        Self {
            transitions: Default::default(),
            global_state_root: Default::default(),
            proof: None,
            account: None,
            legacy: None,
        }
    }

    /// Initializes a new `Execution` instance with the given transitions.
    pub fn from(
        transitions: impl Iterator<Item = Transition<N>>,
        global_state_root: N::StateRoot,
        proof: Option<Proof<N>>,
    ) -> Result<Self> {
        // Construct the execution.
        let execution = Self {
            transitions: transitions.map(|t| (*t.id(), t)).collect(),
            global_state_root,
            proof,
            account: None,
            legacy: None,
        };
        // Ensure the transitions are not empty.
        ensure!(!execution.transitions.is_empty(), "Execution cannot initialize from empty list of transitions");
        // Return the new `Execution` instance.
        Ok(execution)
    }

    /// Returns the size in bytes.
    pub fn size_in_bytes(&self) -> Result<u64> {
        Ok(u64::try_from(self.to_bytes_le()?.len())?)
    }

    /// Returns the global state root.
    pub const fn global_state_root(&self) -> N::StateRoot {
        self.global_state_root
    }

    /// Returns the proof.
    pub const fn proof(&self) -> Option<&Proof<N>> {
        self.proof.as_ref()
    }

    /// Returns the execution ID.
    pub fn to_execution_id(&self) -> Result<Field<N>> {
        Ok(*Transaction::execution_tree(self)?.root())
    }
}

impl<N: Network> Execution<N> {
    /// Returns `true` if the execution contains the transition for the given transition ID.
    pub fn contains_transition(&self, transition_id: &N::TransitionID) -> bool {
        self.transitions.contains_key(transition_id)
    }

    /// Returns the `Transition` corresponding to the given transition ID. This method is `O(1)`.
    pub fn get_transition(&self, transition_id: &N::TransitionID) -> Option<&Transition<N>> {
        self.transitions.get(transition_id)
    }

    /// Returns the program ID corresponding to the given transition ID. This method is `O(1)`.
    pub fn get_program_id(&self, transition_id: &N::TransitionID) -> Option<&ProgramID<N>> {
        self.transitions.get(transition_id).map(|t| t.program_id())
    }

    /// Returns the `Transition` at the given index.
    pub fn get(&self, index: usize) -> Result<&Transition<N>> {
        match self.transitions.get_index(index) {
            Some((_, transition)) => Ok(transition),
            None => bail!("Transition index {index} out of bounds in the execution object"),
        }
    }

    /// Returns the next `Transition` in the execution.
    pub fn peek(&self) -> Result<&Transition<N>> {
        self.get(self.len() - 1)
    }

    /// Appends the given `Transition` to the execution.
    pub fn push(&mut self, transition: Transition<N>) {
        self.transitions.insert(*transition.id(), transition);
    }

    /// Pops the last `Transition` from the execution.
    pub fn pop(&mut self) -> Result<Transition<N>> {
        match self.transitions.pop() {
            Some((_, transition)) => Ok(transition),
            None => bail!("Cannot pop a transition from an empty execution object"),
        }
    }

    /// Returns the number of transitions in the execution.
    pub fn len(&self) -> usize {
        self.transitions.len()
    }

    /// Returns `true` if the execution is empty.
    pub fn is_empty(&self) -> bool {
        self.transitions.is_empty()
    }
}

impl<N: Network> Execution<N> {
    /// Returns a consuming iterator over the underlying transitions.
    pub fn into_transitions(self) -> impl ExactSizeIterator + DoubleEndedIterator<Item = Transition<N>> {
        self.transitions.into_values()
    }

    /// Returns an iterator over the underlying transitions.
    pub fn transitions(&self) -> impl '_ + ExactSizeIterator + DoubleEndedIterator<Item = &Transition<N>> + Clone {
        self.transitions.values()
    }

    /// Returns an iterator over the commitments.
    pub fn commitments(&self) -> impl '_ + Iterator<Item = &Field<N>> {
        self.transitions.values().flat_map(Transition::commitments)
    }
}

#[cfg(test)]
pub mod test_helpers {
    use super::*;

    type CurrentNetwork = console::network::MainnetV0;

    /// Samples a random execution.
    pub(crate) fn sample_execution(rng: &mut TestRng, index: usize) -> Execution<CurrentNetwork> {
        // Sample the genesis block.
        let block = crate::test_helpers::sample_genesis_block(rng);
        // Retrieve a transaction.
        let transaction = block.transactions().iter().nth(index).unwrap().deref().clone();
        // Retrieve the execution.
        if let Transaction::Execute(_, _, execution, _) = transaction {
            *execution
        } else {
            panic!("Index {index} exceeded the number of executions in the genesis block")
        }
    }
}
