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
    account::{NoteOpening, RecordDecryptionKey},
    program::{Entry, Plaintext},
};
use snarkvm_synthesizer_snark::{DeliveryStatement, NoteStatement};

/// A wallet checks the sender and each recipient against the same trusted chain and frozen root.
#[derive(Clone, Copy)]
pub struct NoteAccount<'a, N: Network> {
    pub owner: Address<N>,
    pub destination: &'a ZAddress,
    pub path: Option<&'a MerklePath<N, 32>>,
}

impl<N: Network> NoteAccount<'_, N> {
    pub(crate) fn check(&self, genesis: N::BlockHash, root: Field<N>) -> Result<()> {
        match self.path {
            Some(path) => self.destination.verify_migration::<N>(genesis, self.owner, root, path),
            None => {
                ensure!(self.destination.derived_address::<N>()? == self.owner, "Incorrect derived note owner");
                Ok(())
            }
        }
    }
}

/// A public deposit, one private spend, or a withdrawal to the signing account.
pub struct NoteRequest<'a, N: Network> {
    pub root: Field<N>,
    pub sender: NoteAccount<'a, N>,
    pub input: Option<&'a NoteOpening<N>>,
    pub deposit: u64,
    pub withdrawal: u64,
    pub outputs: &'a [(NoteAccount<'a, N>, u64)],
}

impl<N: Network> NoteRequest<'_, N> {
    pub fn sign<R: Rng + CryptoRng>(
        &self,
        call: RecordCall<N>,
        key: &MlDsa65SigningKey,
        rng: &mut R,
    ) -> Result<SignedBuiltin<N>> {
        self.build(call, key, false, rng)
    }

    /// Delivers a v1 credits record for each output, with a separate proof of encryption.
    pub fn sign_records<R: Rng + CryptoRng>(
        &self,
        call: RecordCall<N>,
        key: &MlDsa65SigningKey,
        rng: &mut R,
    ) -> Result<SignedBuiltin<N>> {
        ensure!(!self.outputs.is_empty(), "Missing encrypted record");
        self.build(call, key, true, rng)
    }

    fn build<R: Rng + CryptoRng>(
        &self,
        call: RecordCall<N>,
        key: &MlDsa65SigningKey,
        deliver: bool,
        rng: &mut R,
    ) -> Result<SignedBuiltin<N>> {
        ensure!(N::CREDITS_ALIAS_FREEZE_HEIGHT.is_some() && self.outputs.len() <= 2, "Invalid note request");
        self.sender.check(call.genesis, self.root)?;
        let replacement = self.sender.destination.signing_identity();
        let sharing = self.sender.destination.sharing_digest();
        let keys = ZAddress::account_fields::<N>(replacement, sharing)?;
        let mut available = self.deposit;
        let input = match self.input {
            Some(note) => {
                ensure!(note.owner == self.sender.owner && note.keys == keys && self.deposit == 0, "Wrong note input");
                available = note.amount;
                note.commitment()?
            }
            None => Field::zero(),
        };
        let mut outputs = Vec::with_capacity(self.outputs.len());
        let mut openings = Vec::with_capacity(self.outputs.len());
        for (recipient, amount) in self.outputs {
            recipient.check(call.genesis, self.root)?;
            available = available.checked_sub(*amount).ok_or_else(|| anyhow!("Excess note payment"))?;
            let (note, opening) =
                AccountNote::seal(call.genesis, recipient.owner, recipient.destination, *amount, rng)?;
            outputs.push(note);
            openings.push((opening, recipient.path));
        }
        ensure!(available == self.withdrawal, "Unbalanced note payment");
        let mut records = Vec::with_capacity(if deliver { outputs.len() } else { 0 });
        if deliver {
            for (output, (opening, _)) in outputs.iter().zip_eq(&openings) {
                let (commitment, ciphertext, proof) = DeliveryStatement::prove(opening, output.context()?, rng)?;
                records.push(Delivery { commitment, ciphertext, proof });
            }
        }
        let notes = NoteBatch { input, deposit: self.deposit, withdrawal: self.withdrawal, outputs, records };
        let action = if deliver {
            BuiltinAction::TransferRecords {
                replacement,
                sharing,
                root: self.root,
                count: u8::try_from(notes.outputs.len())?,
                payload: notes.digest()?,
            }
        } else {
            BuiltinAction::TransferNotes {
                replacement,
                sharing,
                root: self.root,
                count: u8::try_from(notes.outputs.len())?,
                payload: notes.digest()?,
            }
        };
        let body = call.body(self.sender.owner, action)?;
        let auth = SignedBuiltin::sign_alias(&body, key, replacement)?;
        let proof = notes.statement(&body)?.prove(self.sender.path, self.input, &openings, rng)?;
        Ok(SignedBuiltin { body, authorization: BuiltinAuthorization::Notes(auth, Box::new(proof), Box::new(notes)) })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Delivery<N: Network> {
    commitment: Field<N>,
    ciphertext: Record<N, Ciphertext<N>>,
    proof: Proof<N>,
}

/// The spent commitment is public. Each output hides its owner and value until opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteBatch<N: Network> {
    pub input: Field<N>,
    pub deposit: u64,
    pub withdrawal: u64,
    pub outputs: Vec<AccountNote<N>>,
    records: Vec<Delivery<N>>,
}

impl<N: Network> NoteBatch<N> {
    pub(super) fn read<R: Read>(
        count: u8,
        deliver: bool,
        mut reader: R,
        read_proof: impl Fn(&mut R) -> IoResult<Proof<N>>,
    ) -> IoResult<Self> {
        if count > 2 {
            return Err(error("Too many note outputs"));
        }
        Ok(Self {
            input: Field::read_le(&mut reader)?,
            deposit: u64::read_le(&mut reader)?,
            withdrawal: u64::read_le(&mut reader)?,
            outputs: (0..count).map(|_| AccountNote::read_le(&mut reader)).collect::<IoResult<_>>()?,
            records: (0..if deliver { count } else { 0 })
                .map(|_| {
                    let (commitment, ciphertext) = record::read_credits(&mut reader)?;
                    Ok(Delivery { commitment, ciphertext, proof: read_proof(&mut reader)? })
                })
                .collect::<IoResult<_>>()?,
        })
    }

    pub(super) fn write<W: Write>(&self, mut writer: W) -> IoResult<()> {
        self.input.write_le(&mut writer)?;
        self.deposit.write_le(&mut writer)?;
        self.withdrawal.write_le(&mut writer)?;
        for output in &self.outputs {
            output.write_le(&mut writer)?;
        }
        for delivery in &self.records {
            record::write_credits(&delivery.commitment, &delivery.ciphertext, &mut writer)?;
            delivery.proof.write_le(&mut writer)?;
        }
        Ok(())
    }

    pub(super) fn verify_records(&self) -> Result<()> {
        for (record, note) in self.records.iter().zip(&self.outputs) {
            DeliveryStatement::verify(note, record.commitment, &record.ciphertext, &record.proof)?;
        }
        Ok(())
    }

    fn digest(&self) -> Result<Field<N>> {
        let mut bytes = b"aleo/pq/notes/v1".to_vec();
        self.write(&mut bytes)?;
        N::hash_bhp1024(&bytes.to_bits_le())
    }

    pub(super) fn statement(&self, body: &BuiltinBody<N>) -> Result<NoteStatement<N>> {
        let BuiltinAddress::Legacy(owner) = body.signer else { bail!("Expected an account owner") };
        let (BuiltinAction::TransferRecords { replacement, sharing, root, count, payload }
        | BuiltinAction::TransferNotes { replacement, sharing, root, count, payload }) = body.action
        else {
            bail!("Expected a note payment")
        };
        let deliveries =
            if matches!(body.action, BuiltinAction::TransferRecords { .. }) { usize::from(count) } else { 0 };
        ensure!(self.records.len() == deliveries, "Wrong delivery count");
        ensure!(
            count <= 2 && self.outputs.len() == usize::from(count) && self.digest()? == payload,
            "Incorrect note payload"
        );
        ensure!(self.input.is_zero() == (self.deposit > 0), "Expected one input or deposit");
        ensure!(self.deposit == 0 || self.withdrawal == 0, "Invalid simultaneous deposit and withdrawal");
        ensure!(self.outputs.is_empty() == (self.withdrawal > 0), "Expected encrypted outputs or full withdrawal");
        ensure!(count != 2 || self.outputs[0].commitment != self.outputs[1].commitment, "Repeated note commitment");
        let leaf = AliasRegistry::<N>::migration_leaf(body.genesis, owner, replacement, sharing)?
            .try_into()
            .map_err(|_| anyhow!("Invalid note account leaf"))?;
        NoteStatement::new(root, leaf, self.input, self.deposit, self.withdrawal, &self.outputs)
    }
}

impl<N: Network> SignedBuiltin<N> {
    /// Decrypts the record and checks it against the authenticated note and the v1 commitment.
    pub fn open_record(
        &self,
        index: usize,
        owner: Address<N>,
        destination: &ZAddress,
        key: &RecordDecryptionKey,
    ) -> Result<Record<N, Plaintext<N>>> {
        let notes = self.notes()?;
        let delivery = notes.records.get(index).ok_or_else(|| anyhow!("Missing record"))?;
        let note = notes.outputs.get(index).ok_or_else(|| anyhow!("Missing note"))?;
        let opening = note.open(self.body.genesis, owner, destination, key)?;
        let rvk = DeliveryStatement::view_key(&opening, note.context()?)?;
        let record = delivery.ciphertext.decrypt_symmetric_unchecked(&rvk)?;
        ensure!(
            record.to_commitment(&ProgramID::credits(), &"credits".parse()?, &rvk)? == delivery.commitment,
            "Wrong record commitment"
        );
        ensure!(
            **record.owner() == owner
                && record.data().get(&"microcredits".parse::<Identifier<N>>()?)
                    == Some(&Entry::Private(Plaintext::from(Literal::U64(U64::new(opening.amount))))),
            "Record does not match payment"
        );
        Ok(record)
    }

    pub fn notes(&self) -> Result<&NoteBatch<N>> {
        let BuiltinAuthorization::Notes(_, _, notes) = &self.authorization else { bail!("Expected encrypted notes") };
        Ok(notes)
    }
}

use console::program::{Identifier, Literal, ProgramID};
use snarkvm_synthesizer_snark::AccountStatement;

/// A public, single-function invocation pinned to the deployed program and edition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountProgram<N: Network> {
    pub program: ProgramID<N>,
    pub function: Identifier<N>,
    pub checksum: Field<N>,
    pub edition: u16,
    pub inputs: Vec<Literal<N>>,
}

impl<N: Network> AccountProgram<N> {
    /// A fixed development fee covers the bounded public finalize scope.
    pub const COMPUTE_BUDGET: u64 = 100_000;
    pub(super) const MAX_SIZE: u16 = 1024;

    pub(super) fn encode(&self) -> Result<Vec<u8>> {
        ensure!(
            self.program != ProgramID::credits() && self.program != "credits_t.aleo".parse()?,
            "Reserved account program"
        );
        ensure!(self.inputs.len() <= 16, "Too many public arguments");
        let mut bytes = self.program.to_bytes_le()?;
        self.function.write_le(&mut bytes)?;
        self.checksum.write_le(&mut bytes)?;
        self.edition.write_le(&mut bytes)?;
        u8::try_from(self.inputs.len())?.write_le(&mut bytes)?;
        for input in &self.inputs {
            ensure!(
                !matches!(input, Literal::Transparent(..) | Literal::String(..)),
                "Expected a fixed-width public argument"
            );
            input.write_le(&mut bytes)?;
        }
        ensure!(bytes.len() <= usize::from(Self::MAX_SIZE), "Account program exceeds size limit");
        Ok(bytes)
    }

    pub(super) fn read<R: Read>(size: u16, mut reader: R) -> IoResult<Self> {
        if size > Self::MAX_SIZE {
            return Err(error("Oversized program request"));
        }
        let mut bytes = vec![0; usize::from(size)];
        reader.read_exact(&mut bytes)?;
        let mut input = bytes.as_slice();
        let program = ProgramID::read_le(&mut input)?;
        let function = Identifier::read_le(&mut input)?;
        let checksum = Field::read_le(&mut input)?;
        let edition = u16::read_le(&mut input)?;
        let count = u8::read_le(&mut input)?;
        if count > 16 {
            return Err(error("Too many public arguments"));
        }
        let inputs = (0..count).map(|_| Literal::read_le(&mut input)).collect::<IoResult<_>>()?;
        let request = Self { program, function, checksum, edition, inputs };
        if request.encode().map_err(|e| error(e.to_string()))? != bytes {
            return Err(error("Noncanonical account program"));
        }
        Ok(request)
    }

    fn commitment(&self) -> Result<(u16, Field<N>)> {
        let bytes = self.encode()?;
        Ok((u16::try_from(bytes.len())?, N::hash_bhp1024(&to_bits_le![b"aleo/pq/execute/v1", bytes])?))
    }

    pub(super) fn statement(&self, body: &BuiltinBody<N>) -> Result<AccountStatement<N>> {
        let BuiltinAddress::Legacy(owner) = body.signer else { bail!("Expected an account signer") };
        let BuiltinAction::ExecuteAccount { replacement, sharing, root, size, payload } = body.action else {
            bail!("Expected an account program")
        };
        ensure!(self.commitment()? == (size, payload), "Account invocation mismatch");
        let leaf = AliasRegistry::<N>::migration_leaf(body.genesis, owner, replacement, sharing)?
            .try_into()
            .map_err(|_| anyhow!("Invalid account leaf"))?;
        Ok(AccountStatement { root, leaf, intent: body.intent_field()? })
    }

    pub fn sign<R: Rng + CryptoRng>(
        self,
        call: RecordCall<N>,
        root: Field<N>,
        sender: NoteAccount<'_, N>,
        key: &MlDsa65SigningKey,
        rng: &mut R,
    ) -> Result<SignedBuiltin<N>> {
        sender.check(call.genesis, root)?;
        let replacement = sender.destination.signing_identity();
        let sharing = sender.destination.sharing_digest();
        let (size, payload) = self.commitment()?;
        let body =
            call.body(sender.owner, BuiltinAction::ExecuteAccount { replacement, sharing, root, size, payload })?;
        let auth = SignedBuiltin::sign_alias(&body, key, replacement)?;
        let proof = self.statement(&body)?.prove(sender.path, rng)?;
        Ok(SignedBuiltin { body, authorization: BuiltinAuthorization::Execute(auth, Box::new(proof), Box::new(self)) })
    }
}

impl<N: Network> SignedBuiltin<N> {
    pub fn account_program(&self) -> Result<&AccountProgram<N>> {
        let BuiltinAuthorization::Execute(_, _, program) = &self.authorization else {
            bail!("Expected a public program request")
        };
        Ok(program)
    }
}
