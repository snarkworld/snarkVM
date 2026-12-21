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
use crate::{Input, Output};
use console::{
    account::ViewKey,
    program::{Entry, Owner, Plaintext, ProgramID, StatePath},
    types::U8,
};
use snarkvm_synthesizer_snark::{RecordOpening, RecordPayment};

/// Chain context and fee preferences for a wallet's native record calls.
#[derive(Clone, Copy)]
pub struct RecordCall<N: Network> {
    pub genesis: N::BlockHash,
    pub state_root: N::StateRoot,
    pub expires_at: u32,
    pub salt: [u8; 32],
    pub priority_fee: u64,
}

impl<N: Network> RecordCall<N> {
    pub(super) fn body(self, owner: Address<N>, action: BuiltinAction<N>) -> Result<BuiltinBody<N>> {
        let mut body = BuiltinBody {
            network: N::ID,
            genesis: self.genesis,
            state_root: self.state_root,
            expires_at: self.expires_at,
            salt: self.salt,
            base_fee: 0,
            priority_fee: self.priority_fee,
            signer: BuiltinAddress::Legacy(owner),
            action,
        };
        body.base_fee = body.minimum_base_fee()?;
        Ok(body)
    }

    pub fn registration(self, owner: Address<N>, replacement: TAddress) -> Result<BuiltinBody<N>> {
        self.body(owner, BuiltinAction::RegisterAlias { replacement })
    }
}

/// A wallet's private opening for a single original record. Never transmit this object.
pub struct AliasRecord<N: Network> {
    opening: RecordOpening<N>,
    sharing: Option<[u8; 64]>,
    replacement: TAddress,
    genesis: N::BlockHash,
}

impl<N: Network> AliasRecord<N> {
    /// Keep this value secret until spending. It links the input to the protection transaction.
    pub fn recovery_serial(&self) -> Field<N> {
        self.opening.serial
    }

    /// Checks the saved serial and original record against the confirmed protection.
    pub fn restore(
        protection: &BuiltinBody<N>,
        view: &ViewKey<N>,
        record: &Record<N, Plaintext<N>>,
        serial: Field<N>,
    ) -> Result<Self> {
        let BuiltinAction::ProtectRecord { replacement, lock, seal } = protection.action else {
            bail!("Expected a record protection")
        };
        let opening = RecordOpening::restore(*view, record, serial)?;
        ensure!(
            protection.signer == BuiltinAddress::Legacy(opening.owner)
                && RecordOpening::<N>::lock(serial)? == lock
                && opening.seal()? == seal,
            "Record backup does not match protection"
        );
        Ok(Self { opening, sharing: None, replacement, genesis: protection.genesis })
    }

    /// Recovers a lost opening from the original record and the legacy wallet.
    pub fn recover(
        genesis: N::BlockHash,
        old: &PrivateKey<N>,
        replacement: TAddress,
        record: &Record<N, Plaintext<N>>,
    ) -> Result<Self> {
        let (_, opening) = RecordOpening::recover(old, record)?;
        Ok(Self { opening, sharing: None, replacement, genesis })
    }

    /// Proves ownership and inclusion without publishing the old commitment, amount or serial.
    pub fn protect<R: Rng + CryptoRng>(
        call: RecordCall<N>,
        old: &PrivateKey<N>,
        new: &MlDsa65SigningKey,
        record: &Record<N, Plaintext<N>>,
        state: &StatePath<N>,
        rng: &mut R,
    ) -> Result<(SignedBuiltin<N>, Self)> {
        ensure!(
            N::CREDITS_ALIAS_FREEZE_HEIGHT.is_some() && call.state_root == state.global_state_root(),
            "Invalid protection state root"
        );
        let replacement = TAddress::from_ml_dsa_65_public_key(&new.public_key())?;
        let (opening, proof) = RecordOpening::protect(old, record, state, rng)?;
        let action = BuiltinAction::ProtectRecord {
            replacement,
            lock: RecordOpening::<N>::lock(opening.serial)?,
            seal: opening.seal()?,
        };
        let body = call.body(opening.owner, action)?;
        let auth = SignedBuiltin::sign_alias(&body, new, replacement)?;
        Ok((SignedBuiltin { body, authorization: BuiltinAuthorization::ProtectRecord(auth, Box::new(proof)) }, Self {
            opening,
            sharing: None,
            replacement,
            genesis: call.genesis,
        }))
    }

    /// Selects the frozen three-key leaf for a migrated record owner.
    pub fn with_destination(mut self, destination: &ZAddress) -> Result<Self> {
        ensure!(self.replacement == destination.signing_identity(), "Wrong record destination");
        self.sharing = Some(destination.sharing_digest());
        Ok(self)
    }

    /// Spends into two standard encrypted credits records. The second output returns change.
    pub fn transfer<R: Rng + CryptoRng>(
        &self,
        call: RecordCall<N>,
        key: &MlDsa65SigningKey,
        witness: &(Field<N>, MerklePath<N, 32>),
        recipient: Address<N>,
        amount: u64,
        rng: &mut R,
    ) -> Result<SignedBuiltin<N>> {
        ensure!(
            call.genesis == self.genesis && TAddress::from_ml_dsa_65_public_key(&key.public_key())? == self.replacement,
            "Incorrect alias key or chain"
        );
        let leaf = match self.sharing {
            Some(sharing) => {
                AliasRegistry::<N>::migration_leaf(self.genesis, self.opening.owner, self.replacement, sharing)?
            }
            None => AliasRegistry::<N>::leaf(self.genesis, self.opening.owner, self.replacement)?,
        };
        ensure!(N::verify_merkle_path_psd(&witness.1, &witness.0, &leaf), "Wrong record alias path");
        let (payment, proof) = RecordPayment::prove(&self.opening, recipient, amount, rng)?;
        let transition = record_transition(self.opening.serial, self.opening.tag, payment)?;
        let replacement = self.replacement;
        let root = witness.0;
        let seal = self.opening.seal()?;
        let id = **transition.id();
        let payload = N::hash_bhp1024(&transition.to_bytes_le()?.to_bits_le())?;
        let action = match self.sharing {
            Some(sharing) => {
                BuiltinAction::TransferPrivateMigrated { replacement, sharing, root, seal, transition: id, payload }
            }
            None => BuiltinAction::TransferPrivateAlias { replacement, root, seal, transition: id, payload },
        };
        let body = call.body(self.opening.owner, action)?;
        let auth = SignedBuiltin::sign_alias(&body, key, self.replacement)?;
        let membership = body.alias_statement()?.prove(&witness.1, rng)?;
        Ok(SignedBuiltin {
            body,
            authorization: BuiltinAuthorization::TransferPrivateAlias(
                auth,
                Box::new(membership),
                Box::new(proof),
                Box::new(transition),
            ),
        })
    }
}

fn record_transition<N: Network>(serial: Field<N>, tag: Field<N>, payment: RecordPayment<N>) -> Result<Transition<N>> {
    let [first, second] = &payment.outputs;
    ensure!(first.0 != second.0 && first.1.nonce() != second.1.nonce(), "Duplicate alias record output");
    let tpk = N::hash_to_group_psd2(&[serial, tag])?;
    let tcm = N::hash_psd4(&[serial, first.0, second.0])?;
    let scm = N::hash_psd2(&[tcm, tag])?;
    let outputs = payment
        .outputs
        .into_iter()
        .map(|(cm, cipher, sender)| {
            Ok(Output::Record(cm, N::hash_bhp1024(&cipher.to_bits_le())?, Some(cipher), Some(sender)))
        })
        .collect::<Result<Vec<_>>>()?;
    Transition::new(
        ProgramID::credits(),
        "transfer_private_alias".parse()?,
        vec![Input::Record(serial, tag)],
        outputs,
        tpk,
        tcm,
        scm,
    )
}

impl<N: Network> SignedBuiltin<N> {
    pub fn record_transition(&self) -> Option<&Transition<N>> {
        match &self.authorization {
            BuiltinAuthorization::TransferPrivateAlias(_, _, _, transition) => Some(transition),
            _ => None,
        }
    }

    pub(in crate::transaction) fn into_record_transition(self) -> Option<Transition<N>> {
        match self.authorization {
            BuiltinAuthorization::TransferPrivateAlias(_, _, _, transition) => Some(*transition),
            _ => None,
        }
    }

    pub(super) fn verify_record(&self) -> Result<()> {
        let BuiltinAddress::Legacy(owner) = self.body.signer else { bail!("Expected original record owner") };
        match (&self.authorization, self.body.action) {
            (
                BuiltinAuthorization::ProtectRecord(auth, proof),
                BuiltinAction::ProtectRecord { replacement, lock, seal },
            ) => {
                replacement.verify_ml_dsa_65_builtin_call(
                    &auth.public_key,
                    &self.body.to_bytes_le()?,
                    &auth.signature,
                )?;
                RecordOpening::verify(self.body.state_root, owner, lock, seal, proof)
            }
            (
                BuiltinAuthorization::TransferPrivateAlias(auth, membership, proof, tx),
                BuiltinAction::TransferPrivateAlias { replacement, seal, transition, payload, .. }
                | BuiltinAction::TransferPrivateMigrated { replacement, seal, transition, payload, .. },
            ) => {
                replacement.verify_ml_dsa_65_builtin_call(
                    &auth.public_key,
                    &self.body.to_bytes_le()?,
                    &auth.signature,
                )?;
                ensure!(
                    **tx.id() == transition && N::hash_bhp1024(&tx.to_bytes_le()?.to_bits_le())? == payload,
                    "Unexpected record transfer"
                );
                let [Input::Record(serial, tag)] = tx.inputs() else { bail!("Expected one private input") };
                let fields = |output: &Output<N>| -> Result<_> {
                    let Output::Record(cm, checksum, Some(cipher), Some(sender)) = output else {
                        bail!("Expected encrypted credits")
                    };
                    ensure!(N::hash_bhp1024(&cipher.to_bits_le())? == *checksum, "Invalid output checksum");
                    Ok([*cm, *checksum, *sender])
                };
                let [a, b] = tx.outputs() else { bail!("Expected payment and change") };
                self.body.alias_statement()?.verify(membership)?;
                RecordPayment::verify(owner, *serial, *tag, seal, [fields(a)?, fields(b)?], proof)
            }
            _ => bail!("Incorrect record authorization"),
        }
    }
}

// Serial and tag, then two outputs with commitment, encrypted owner, encrypted amount, nonce and encrypted sender.
pub(super) const RECORD_WIRE_SIZE: usize = 12 * 32;

pub(super) fn read_transition<N: Network, R: Read>(mut reader: R) -> IoResult<Transition<N>> {
    let serial = Field::read_le(&mut reader)?;
    let tag = Field::read_le(&mut reader)?;
    let mut output = || -> IoResult<_> {
        let (cm, record) = read_credits(&mut reader)?;
        Ok((cm, record, Field::read_le(&mut reader)?))
    };
    record_transition(serial, tag, RecordPayment { outputs: [output()?, output()?] }).map_err(|e| error(e.to_string()))
}

pub(super) fn write_transition<N: Network, W: Write>(tx: &Transition<N>, mut writer: W) -> IoResult<()> {
    let [Input::Record(serial, tag)] = tx.inputs() else { return Err(error("Invalid input")) };
    serial.write_le(&mut writer)?;
    tag.write_le(&mut writer)?;
    for output in tx.outputs() {
        let Output::Record(cm, _, Some(record), Some(sender)) = output else { return Err(error("Invalid output")) };
        write_credits(cm, record, &mut writer)?;
        sender.write_le(&mut writer)?;
    }
    Ok(())
}

type EncryptedCredits<N> = (Field<N>, Record<N, Ciphertext<N>>);

pub(super) fn read_credits<N: Network, R: Read>(mut reader: R) -> IoResult<EncryptedCredits<N>> {
    let cm = Field::read_le(&mut reader)?;
    let mut cipher = || Ciphertext::try_from(vec![Field::read_le(&mut reader)?]).map_err(|e| error(e.to_string()));
    let owner = Owner::Private(cipher()?);
    let amount = Entry::Private(cipher()?);
    let name = "microcredits".parse().map_err(|e: Error| error(e.to_string()))?;
    let record = Record::<N, Ciphertext<N>>::from_ciphertext(
        owner,
        [(name, amount)].into_iter().collect(),
        Group::read_le(&mut reader)?,
        U8::new(1),
    )
    .map_err(|e| error(e.to_string()))?;
    Ok((cm, record))
}
pub(super) fn write_credits<N: Network, W: Write>(
    cm: &Field<N>,
    record: &Record<N, Ciphertext<N>>,
    mut writer: W,
) -> IoResult<()> {
    let Owner::Private(owner) = record.owner() else { return Err(error("Invalid owner")) };
    let Some(Entry::Private(amount)) = record.data().values().next() else { return Err(error("Invalid amount")) };
    if owner.len() != 1 || amount.len() != 1 {
        return Err(error("Malformed credits ciphertext"));
    }
    cm.write_le(&mut writer)?;
    owner[0].write_le(&mut writer)?;
    amount[0].write_le(&mut writer)?;
    record.nonce().write_le(&mut writer)?;
    Ok(())
}
