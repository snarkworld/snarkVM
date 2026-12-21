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

fn read_identity<N: Network, R: Read>(kind: u8, reader: R) -> IoResult<BuiltinAddress<N>> {
    match kind {
        0 => Ok(BuiltinAddress::Legacy(Address::read_le(reader)?)),
        1 => Ok(BuiltinAddress::Transparent(TAddress::read_le(reader)?)),
        _ => Err(error("Invalid built-in address kind")),
    }
}

fn write_identity<N: Network, W: Write>(address: &BuiltinAddress<N>, mut writer: W, tagged: bool) -> IoResult<()> {
    if tagged {
        u8::from(matches!(address, BuiltinAddress::Transparent(_))).write_le(&mut writer)?;
    }
    match address {
        BuiltinAddress::Legacy(address) => address.write_le(writer),
        BuiltinAddress::Transparent(address) => address.write_le(writer),
    }
}

impl<N: Network> ToBytes for BuiltinBody<N> {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        let function = self.function().map_err(|e| error(e.to_string()))?;
        CALL_VERSION.write_le(&mut writer)?;
        self.network.write_le(&mut writer)?;
        self.genesis.write_le(&mut writer)?;
        (function as u8).write_le(&mut writer)?;
        self.action.write_arguments(&mut writer)?;
        self.salt.write_le(&mut writer)?;
        self.state_root.write_le(&mut writer)?;
        self.expires_at.write_le(&mut writer)?;
        self.base_fee.write_le(&mut writer)?;
        self.priority_fee.write_le(&mut writer)?;
        write_identity(&self.signer, writer, true)
    }
}

impl<N: Network> FromBytes for BuiltinBody<N> {
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        if u8::read_le(&mut reader)? != CALL_VERSION {
            return Err(error("Invalid built-in call version"));
        }
        let network = u16::read_le(&mut reader)?;
        let genesis = N::BlockHash::read_le(&mut reader)?;
        let function = match u8::read_le(&mut reader)? {
            0 => BuiltinFunction::TransferIn,
            1 => BuiltinFunction::Transfer,
            2 => BuiltinFunction::TransferOut,
            3 => BuiltinFunction::BondValidator,
            4 => BuiltinFunction::BondPublic,
            5 => BuiltinFunction::UnbondPublic,
            6 => BuiltinFunction::ClaimUnbondPublic,
            7 => BuiltinFunction::SetValidatorState,
            8 => BuiltinFunction::BondLegacy,
            9 => BuiltinFunction::UnbondLegacy,
            10 => BuiltinFunction::ClaimLegacy,
            11 => BuiltinFunction::RegisterAlias,
            13 => BuiltinFunction::ProtectRecord,
            14 => BuiltinFunction::TransferPrivateAlias,
            12 => BuiltinFunction::TransferAlias,
            15 => BuiltinFunction::MigrateAccount,
            16 => BuiltinFunction::PublishAccount,
            17 => BuiltinFunction::TransferAccount,
            18 => BuiltinFunction::TransferPrivateMigrated,
            19 => BuiltinFunction::TransferNotes,
            21 => BuiltinFunction::TransferRecords,
            20 => BuiltinFunction::ExecuteAccount,
            _ => return Err(error("Invalid built-in function tag")),
        };
        let action = BuiltinAction::read_arguments(function, &mut reader)?;
        let salt = <[u8; 32]>::read_le(&mut reader)?;
        let state_root = N::StateRoot::read_le(&mut reader)?;
        let expires_at = u32::read_le(&mut reader)?;
        let base_fee = u64::read_le(&mut reader)?;
        let priority_fee = u64::read_le(&mut reader)?;
        let signer_kind = u8::read_le(&mut reader)?;
        let signer = read_identity(signer_kind, reader)?;
        let body = Self { network, genesis, state_root, expires_at, base_fee, priority_fee, salt, signer, action };
        if body.function().map_err(|e| error(e.to_string()))? != function {
            return Err(error("Built-in function does not match the address kinds"));
        }
        Ok(body)
    }

    fn from_bytes_le(mut bytes: &[u8]) -> Result<Self> {
        let body = Self::read_le(&mut bytes)?;
        ensure!(bytes.is_empty(), "Trailing bytes in built-in body");
        Ok(body)
    }

    fn from_bytes_le_unchecked(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes_le(bytes)
    }
}

impl<N: Network> BuiltinAction<N> {
    fn write_arguments<W: Write>(&self, mut writer: W) -> IoResult<()> {
        match self {
            Self::Transfer { recipient, amount } => {
                write_identity(recipient, &mut writer, false)?;
                amount.write_le(writer)
            }
            Self::BondValidator { withdrawal, amount, commission } => {
                withdrawal.write_le(&mut writer)?;
                amount.write_le(&mut writer)?;
                commission.write_le(writer)
            }
            Self::BondPublic { validator, withdrawal, amount } => {
                validator.write_le(&mut writer)?;
                withdrawal.write_le(&mut writer)?;
                amount.write_le(writer)
            }
            Self::UnbondPublic { staker, amount } => {
                staker.write_le(&mut writer)?;
                amount.write_le(writer)
            }
            Self::ClaimUnbondPublic { staker } => staker.write_le(writer),
            Self::SetValidatorState { is_open } => is_open.write_le(writer),
            Self::BondLegacy { validator, withdrawal, amount } => {
                validator.write_le(&mut writer)?;
                write_identity(withdrawal, &mut writer, true)?;
                amount.write_le(writer)
            }
            Self::UnbondLegacy { staker, amount } => {
                staker.write_le(&mut writer)?;
                amount.write_le(writer)
            }
            Self::ClaimLegacy { staker } => staker.write_le(writer),
            Self::ExecuteAccount { replacement, sharing, root, size, payload } => {
                replacement.write_le(&mut writer)?;
                sharing.write_le(&mut writer)?;
                root.write_le(&mut writer)?;
                size.write_le(&mut writer)?;
                payload.write_le(writer)
            }
            Self::TransferRecords { replacement, sharing, root, count, payload }
            | Self::TransferNotes { replacement, sharing, root, count, payload } => {
                replacement.write_le(&mut writer)?;
                sharing.write_le(&mut writer)?;
                root.write_le(&mut writer)?;
                count.write_le(&mut writer)?;
                payload.write_le(writer)
            }
            Self::MigrateAccount { replacement, sharing } | Self::PublishAccount { replacement, sharing } => {
                replacement.write_le(&mut writer)?;
                sharing.write_le(writer)
            }
            Self::TransferAccount { replacement, sharing, root, recipient, amount } => {
                replacement.write_le(&mut writer)?;
                sharing.write_le(&mut writer)?;
                root.is_some().write_le(&mut writer)?;
                if let Some(root) = root {
                    root.write_le(&mut writer)?;
                }
                recipient.write_le(&mut writer)?;
                amount.write_le(writer)
            }
            Self::TransferPrivateMigrated { replacement, sharing, root, seal, transition, payload } => {
                replacement.write_le(&mut writer)?;
                sharing.write_le(&mut writer)?;
                root.write_le(&mut writer)?;
                seal.write_le(&mut writer)?;
                transition.write_le(&mut writer)?;
                payload.write_le(writer)
            }
            Self::RegisterAlias { replacement } => replacement.write_le(writer),
            Self::ProtectRecord { replacement, lock, seal } => {
                replacement.write_le(&mut writer)?;
                lock.write_le(&mut writer)?;
                seal.write_le(writer)
            }
            Self::TransferPrivateAlias { replacement, root, seal, transition, payload } => {
                replacement.write_le(&mut writer)?;
                root.write_le(&mut writer)?;
                seal.write_le(&mut writer)?;
                transition.write_le(&mut writer)?;
                payload.write_le(writer)
            }
            Self::TransferAlias { replacement, root, recipient, amount } => {
                replacement.write_le(&mut writer)?;
                root.write_le(&mut writer)?;
                write_identity(recipient, &mut writer, true)?;
                amount.write_le(writer)
            }
        }
    }

    fn read_arguments<R: Read>(function: BuiltinFunction, mut reader: R) -> IoResult<Self> {
        Ok(match function {
            BuiltinFunction::TransferIn | BuiltinFunction::Transfer => Self::Transfer {
                recipient: BuiltinAddress::Transparent(TAddress::read_le(&mut reader)?),
                amount: u64::read_le(reader)?,
            },
            BuiltinFunction::TransferOut => Self::Transfer {
                recipient: BuiltinAddress::Legacy(Address::read_le(&mut reader)?),
                amount: u64::read_le(reader)?,
            },
            BuiltinFunction::BondValidator => Self::BondValidator {
                withdrawal: TAddress::read_le(&mut reader)?,
                amount: u64::read_le(&mut reader)?,
                commission: u8::read_le(reader)?,
            },
            BuiltinFunction::BondPublic => Self::BondPublic {
                validator: TAddress::read_le(&mut reader)?,
                withdrawal: TAddress::read_le(&mut reader)?,
                amount: u64::read_le(reader)?,
            },
            BuiltinFunction::UnbondPublic => {
                Self::UnbondPublic { staker: TAddress::read_le(&mut reader)?, amount: u64::read_le(reader)? }
            }
            BuiltinFunction::ClaimUnbondPublic => Self::ClaimUnbondPublic { staker: TAddress::read_le(reader)? },
            BuiltinFunction::SetValidatorState => Self::SetValidatorState { is_open: bool::read_le(reader)? },
            BuiltinFunction::BondLegacy => Self::BondLegacy {
                validator: TAddress::read_le(&mut reader)?,
                withdrawal: read_identity(u8::read_le(&mut reader)?, &mut reader)?,
                amount: u64::read_le(reader)?,
            },
            BuiltinFunction::UnbondLegacy => {
                Self::UnbondLegacy { staker: Address::read_le(&mut reader)?, amount: u64::read_le(reader)? }
            }
            BuiltinFunction::ExecuteAccount => Self::ExecuteAccount {
                replacement: TAddress::read_le(&mut reader)?,
                sharing: <[u8; 64]>::read_le(&mut reader)?,
                root: Field::read_le(&mut reader)?,
                size: u16::read_le(&mut reader)?,
                payload: Field::read_le(reader)?,
            },
            BuiltinFunction::TransferRecords => Self::TransferRecords {
                replacement: TAddress::read_le(&mut reader)?,
                sharing: <[u8; 64]>::read_le(&mut reader)?,
                root: Field::read_le(&mut reader)?,
                count: u8::read_le(&mut reader)?,
                payload: Field::read_le(reader)?,
            },
            BuiltinFunction::TransferNotes => Self::TransferNotes {
                replacement: TAddress::read_le(&mut reader)?,
                sharing: <[u8; 64]>::read_le(&mut reader)?,
                root: Field::read_le(&mut reader)?,
                count: u8::read_le(&mut reader)?,
                payload: Field::read_le(reader)?,
            },
            BuiltinFunction::MigrateAccount => Self::MigrateAccount {
                replacement: TAddress::read_le(&mut reader)?,
                sharing: <[u8; 64]>::read_le(reader)?,
            },
            BuiltinFunction::PublishAccount => Self::PublishAccount {
                replacement: TAddress::read_le(&mut reader)?,
                sharing: <[u8; 64]>::read_le(reader)?,
            },
            BuiltinFunction::TransferAccount => Self::TransferAccount {
                replacement: TAddress::read_le(&mut reader)?,
                sharing: <[u8; 64]>::read_le(&mut reader)?,
                root: bool::read_le(&mut reader)?.then(|| Field::read_le(&mut reader)).transpose()?,
                recipient: Address::read_le(&mut reader)?,
                amount: u64::read_le(reader)?,
            },
            BuiltinFunction::TransferPrivateMigrated => Self::TransferPrivateMigrated {
                replacement: TAddress::read_le(&mut reader)?,
                sharing: <[u8; 64]>::read_le(&mut reader)?,
                root: Field::read_le(&mut reader)?,
                seal: Field::read_le(&mut reader)?,
                transition: Field::read_le(&mut reader)?,
                payload: Field::read_le(reader)?,
            },
            BuiltinFunction::RegisterAlias => Self::RegisterAlias { replacement: TAddress::read_le(reader)? },
            BuiltinFunction::ProtectRecord => Self::ProtectRecord {
                replacement: TAddress::read_le(&mut reader)?,
                lock: Field::read_le(&mut reader)?,
                seal: Field::read_le(&mut reader)?,
            },
            BuiltinFunction::TransferPrivateAlias => Self::TransferPrivateAlias {
                replacement: TAddress::read_le(&mut reader)?,
                root: Field::read_le(&mut reader)?,
                seal: Field::read_le(&mut reader)?,
                transition: Field::read_le(&mut reader)?,
                payload: Field::read_le(&mut reader)?,
            },
            BuiltinFunction::TransferAlias => Self::TransferAlias {
                replacement: TAddress::read_le(&mut reader)?,
                root: Field::read_le(&mut reader)?,
                recipient: read_identity(u8::read_le(&mut reader)?, &mut reader)?,
                amount: u64::read_le(reader)?,
            },
            BuiltinFunction::ClaimLegacy => Self::ClaimLegacy { staker: Address::read_le(reader)? },
        })
    }
}

impl<N: Network> BuiltinAuthorization<N> {
    pub(super) fn read_le<R: Read>(body: &BuiltinBody<N>, mut reader: R) -> IoResult<Self> {
        let tag = u8::read_le(&mut reader)?;
        let read_ml = |r: &mut R| -> IoResult<_> {
            Ok(Box::new(MlDsa65Authorization {
                public_key: <[u8; ML_DSA_65_PUBLIC_KEY_SIZE]>::read_le(&mut *r)?,
                signature: <[u8; ML_DSA_65_SIGNATURE_SIZE]>::read_le(r)?,
            }))
        };
        let read_proof = |reader: &mut R| -> IoResult<Proof<N>> {
            let mut bytes = vec![0u8; AliasStatement::<N>::proof_size().map_err(|e| error(e.to_string()))?];
            reader.read_exact(&mut bytes)?;
            // An alias proof always contains one circuit with one instance.
            let mut header = bytes.as_slice();
            if u8::read_le(&mut header)? != 1 || u64::read_le(&mut header)? != 1 || u64::read_le(&mut header)? != 1 {
                return Err(error("Invalid alias proof header"));
            }
            let proof = Proof::read_le(bytes.as_slice())?;
            if proof.to_bytes_le().map_err(|e| error(e.to_string()))? != bytes {
                return Err(error("Noncanonical alias proof"));
            }
            Ok(proof)
        };
        match (tag, body.signer) {
            (EXECUTE_AUTH, BuiltinAddress::Legacy(_)) => {
                let BuiltinAction::ExecuteAccount { size, .. } = body.action else {
                    return Err(error("Incorrect program action"));
                };
                Ok(Self::Execute(
                    read_ml(&mut reader)?,
                    Box::new(read_proof(&mut reader)?),
                    Box::new(AccountProgram::read(size, reader)?),
                ))
            }
            (NOTES_AUTH, BuiltinAddress::Legacy(_)) => {
                let (BuiltinAction::TransferRecords { count, .. } | BuiltinAction::TransferNotes { count, .. }) =
                    body.action
                else {
                    return Err(error("Incorrect note action"));
                };
                Ok(Self::Notes(
                    read_ml(&mut reader)?,
                    Box::new(read_proof(&mut reader)?),
                    Box::new(NoteBatch::read(
                        count,
                        matches!(body.action, BuiltinAction::TransferRecords { .. }),
                        reader,
                        read_proof,
                    )?),
                ))
            }
            (MIGRATE_AUTH, BuiltinAddress::Legacy(_))
                if matches!(body.action, BuiltinAction::MigrateAccount { .. }) =>
            {
                Ok(Self::MigrateAccount(
                    read_ml(&mut reader)?,
                    Box::new(ZAddress::read_le(&mut reader)?),
                    Box::new(read_proof(&mut reader)?),
                ))
            }
            (PUBLISH_AUTH, BuiltinAddress::Legacy(_))
                if matches!(body.action, BuiltinAction::PublishAccount { .. }) =>
            {
                Ok(Self::PublishAccount(read_ml(&mut reader)?, Box::new(ZAddress::read_le(reader)?)))
            }
            (DERIVED_AUTH, BuiltinAddress::Legacy(_))
                if matches!(body.action, BuiltinAction::TransferAccount { root: None, .. }) =>
            {
                Ok(Self::Derived(read_ml(&mut reader)?))
            }
            (PROTECT_AUTH, BuiltinAddress::Legacy(_)) if matches!(body.action, BuiltinAction::ProtectRecord { .. }) => {
                Ok(Self::ProtectRecord(read_ml(&mut reader)?, Box::new(read_proof(&mut reader)?)))
            }
            (PRIVATE_AUTH, BuiltinAddress::Legacy(_))
                if matches!(
                    body.action,
                    BuiltinAction::TransferPrivateAlias { .. } | BuiltinAction::TransferPrivateMigrated { .. }
                ) =>
            {
                Ok(Self::TransferPrivateAlias(
                    read_ml(&mut reader)?,
                    Box::new(read_proof(&mut reader)?),
                    Box::new(read_proof(&mut reader)?),
                    Box::new(record::read_transition(reader)?),
                ))
            }
            (REGISTER_ALIAS_AUTH, BuiltinAddress::Legacy(_))
                if matches!(body.action, BuiltinAction::RegisterAlias { .. }) =>
            {
                Ok(Self::RegisterAlias(Signature::read_le(&mut reader)?, read_ml(&mut reader)?))
            }
            (TRANSFER_ALIAS_AUTH, BuiltinAddress::Legacy(_))
                if matches!(
                    body.action,
                    BuiltinAction::TransferAlias { .. } | BuiltinAction::TransferAccount { root: Some(_), .. }
                ) =>
            {
                let auth = read_ml(&mut reader)?;
                let proof = read_proof(&mut reader)?;
                Ok(Self::TransferAlias(auth, Box::new(proof)))
            }
            (LEGACY_AUTH, BuiltinAddress::Legacy(address)) => {
                if Address::read_le(&mut reader)? != address {
                    return Err(error("Legacy authorization address does not match the signer"));
                }
                Ok(Self::Legacy(Signature::read_le(reader)?))
            }
            (ML_DSA_65_AUTH, BuiltinAddress::Transparent(address)) if tag == address.as_bytes()[0] => {
                Ok(Self::MlDsa65(read_ml(&mut reader)?))
            }
            (P521_AUTH, BuiltinAddress::Transparent(address)) if tag == address.as_bytes()[0] => Ok(Self::P521 {
                public_key: <[u8; P521_PUBLIC_KEY_SIZE]>::read_le(&mut reader)?,
                signature: <[u8; P521_SIGNATURE_SIZE]>::read_le(reader)?,
            }),
            _ => Err(error("Invalid built-in authorization tag for the signer")),
        }
    }

    pub(super) fn write_le<W: Write>(&self, signer: BuiltinAddress<N>, mut writer: W) -> IoResult<()> {
        match (self, signer) {
            (Self::Execute(auth, proof, program), BuiltinAddress::Legacy(_)) => {
                EXECUTE_AUTH.write_le(&mut writer)?;
                auth.public_key.write_le(&mut writer)?;
                auth.signature.write_le(&mut writer)?;
                proof.write_le(&mut writer)?;
                writer.write_all(&program.encode().map_err(|e| error(e.to_string()))?)
            }
            (Self::Notes(auth, proof, notes), BuiltinAddress::Legacy(_)) => {
                NOTES_AUTH.write_le(&mut writer)?;
                auth.public_key.write_le(&mut writer)?;
                auth.signature.write_le(&mut writer)?;
                proof.write_le(&mut writer)?;
                notes.write(writer)
            }
            (Self::MigrateAccount(auth, destination, proof), BuiltinAddress::Legacy(_)) => {
                MIGRATE_AUTH.write_le(&mut writer)?;
                auth.public_key.write_le(&mut writer)?;
                auth.signature.write_le(&mut writer)?;
                destination.write_le(&mut writer)?;
                proof.write_le(writer)
            }
            (Self::PublishAccount(auth, destination), BuiltinAddress::Legacy(_)) => {
                PUBLISH_AUTH.write_le(&mut writer)?;
                auth.public_key.write_le(&mut writer)?;
                auth.signature.write_le(&mut writer)?;
                destination.write_le(writer)
            }
            (Self::Derived(auth), BuiltinAddress::Legacy(_)) => {
                DERIVED_AUTH.write_le(&mut writer)?;
                auth.public_key.write_le(&mut writer)?;
                auth.signature.write_le(writer)
            }
            (Self::RegisterAlias(signature, auth), BuiltinAddress::Legacy(_)) => {
                REGISTER_ALIAS_AUTH.write_le(&mut writer)?;
                signature.write_le(&mut writer)?;
                auth.public_key.write_le(&mut writer)?;
                auth.signature.write_le(writer)
            }
            (Self::TransferPrivateAlias(auth, membership, proof, transition), BuiltinAddress::Legacy(_)) => {
                PRIVATE_AUTH.write_le(&mut writer)?;
                auth.public_key.write_le(&mut writer)?;
                auth.signature.write_le(&mut writer)?;
                membership.write_le(&mut writer)?;
                proof.write_le(&mut writer)?;
                record::write_transition(transition, writer)
            }
            (Self::TransferAlias(auth, proof) | Self::ProtectRecord(auth, proof), BuiltinAddress::Legacy(_)) => {
                let tag = if matches!(self, Self::ProtectRecord(..)) { PROTECT_AUTH } else { TRANSFER_ALIAS_AUTH };
                tag.write_le(&mut writer)?;
                auth.public_key.write_le(&mut writer)?;
                auth.signature.write_le(&mut writer)?;
                proof.write_le(writer)
            }
            (Self::Legacy(signature), BuiltinAddress::Legacy(address)) => {
                LEGACY_AUTH.write_le(&mut writer)?;
                address.write_le(&mut writer)?;
                signature.write_le(writer)
            }
            (Self::MlDsa65(auth), BuiltinAddress::Transparent(address)) if address.as_bytes()[0] == ML_DSA_65_AUTH => {
                ML_DSA_65_AUTH.write_le(&mut writer)?;
                auth.public_key.write_le(&mut writer)?;
                auth.signature.write_le(writer)
            }
            (Self::P521 { public_key, signature }, BuiltinAddress::Transparent(address))
                if address.as_bytes()[0] == P521_AUTH =>
            {
                P521_AUTH.write_le(&mut writer)?;
                public_key.write_le(&mut writer)?;
                signature.write_le(writer)
            }
            _ => Err(error("Built-in authorization does not match the signer")),
        }
    }
}

impl<N: Network> SignedBuiltin<N> {
    pub(in crate::transaction) fn read_unverified<R: Read>(mut reader: R) -> IoResult<Self> {
        let body = BuiltinBody::read_le(&mut reader)?;
        let authorization = BuiltinAuthorization::read_le(&body, reader)?;
        Ok(Self { body, authorization })
    }
}

impl<N: Network> FromBytes for SignedBuiltin<N> {
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        let signed = Self::read_unverified(reader)?;
        signed.verify().map_err(|e| error(e.to_string()))?;
        Ok(signed)
    }

    fn from_bytes_le(mut bytes: &[u8]) -> Result<Self> {
        let signed = Self::read_le(&mut bytes)?;
        ensure!(bytes.is_empty(), "Trailing bytes in signed built-in call");
        Ok(signed)
    }

    fn from_bytes_le_unchecked(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes_le(bytes)
    }
}

impl<N: Network> ToBytes for SignedBuiltin<N> {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        self.body.write_le(&mut writer)?;
        self.authorization.write_le(self.body.signer, writer)
    }
}
