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

impl<N: Network> BuiltinAddress<N> {
    fn read_identity<R: Read>(kind: u8, reader: R) -> IoResult<Self> {
        match kind {
            0 => Ok(Self::Legacy(Address::read_le(reader)?)),
            1 => Ok(Self::Transparent(TAddress::read_le(reader)?)),
            _ => Err(error("Invalid built-in address kind")),
        }
    }

    fn write_identity<W: Write>(&self, writer: W) -> IoResult<()> {
        match self {
            Self::Legacy(address) => address.write_le(writer),
            Self::Transparent(address) => address.write_le(writer),
        }
    }

    const fn kind(self) -> u8 {
        match self {
            Self::Legacy(_) => 0,
            Self::Transparent(_) => 1,
        }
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
        self.signer.kind().write_le(&mut writer)?;
        self.signer.write_identity(writer)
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
            11 => BuiltinFunction::ZTransfer,
            _ => return Err(error("Invalid built-in function tag")),
        };
        let action = BuiltinAction::read_arguments(function, &mut reader)?;
        let salt = <[u8; 32]>::read_le(&mut reader)?;
        let state_root = N::StateRoot::read_le(&mut reader)?;
        let expires_at = u32::read_le(&mut reader)?;
        let base_fee = u64::read_le(&mut reader)?;
        let priority_fee = u64::read_le(&mut reader)?;
        let signer_kind = u8::read_le(&mut reader)?;
        let signer = BuiltinAddress::read_identity(signer_kind, reader)?;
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
                recipient.write_identity(&mut writer)?;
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
                withdrawal.kind().write_le(&mut writer)?;
                withdrawal.write_identity(&mut writer)?;
                amount.write_le(writer)
            }
            Self::UnbondLegacy { staker, amount } => {
                staker.write_le(&mut writer)?;
                amount.write_le(writer)
            }
            Self::ClaimLegacy { staker } => staker.write_le(writer),
            Self::ZTransfer { digest, length } => {
                digest.write_le(&mut writer)?;
                length.write_le(writer)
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
                withdrawal: BuiltinAddress::read_identity(u8::read_le(&mut reader)?, &mut reader)?,
                amount: u64::read_le(reader)?,
            },
            BuiltinFunction::UnbondLegacy => {
                Self::UnbondLegacy { staker: Address::read_le(&mut reader)?, amount: u64::read_le(reader)? }
            }
            BuiltinFunction::ZTransfer => {
                Self::ZTransfer { digest: Field::read_le(&mut reader)?, length: u16::read_le(reader)? }
            }
            BuiltinFunction::ClaimLegacy => Self::ClaimLegacy { staker: Address::read_le(reader)? },
        })
    }
}

impl<N: Network> BuiltinAuthorization<N> {
    pub(super) fn read_le<R: Read>(signer: BuiltinAddress<N>, mut reader: R) -> IoResult<Self> {
        let tag = u8::read_le(&mut reader)?;
        match (tag, signer) {
            (LEGACY_AUTH, BuiltinAddress::Legacy(address)) => {
                if Address::read_le(&mut reader)? != address {
                    return Err(error("Legacy authorization address does not match the signer"));
                }
                Ok(Self::Legacy(Signature::read_le(reader)?))
            }
            (ML_DSA_65_AUTH, BuiltinAddress::Transparent(address)) if tag == address.as_bytes()[0] => {
                Ok(Self::MlDsa65(Box::new(MlDsa65Authorization {
                    public_key: <[u8; ML_DSA_65_PUBLIC_KEY_SIZE]>::read_le(&mut reader)?,
                    signature: <[u8; ML_DSA_65_SIGNATURE_SIZE]>::read_le(reader)?,
                })))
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
        let authorization = BuiltinAuthorization::read_le(body.signer, &mut reader)?;
        let z_transfer = if let BuiltinAction::ZTransfer { length, .. } = body.action {
            let mut bytes = vec![0; usize::from(length)];
            reader.read_exact(&mut bytes)?;
            Some(Box::new(ZTransfer::from_bytes_le(&bytes).map_err(error)?))
        } else {
            None
        };
        Ok(Self { body, authorization, z_transfer })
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
        self.authorization.write_le(self.body.signer, &mut writer)?;
        self.check_z_payload().map_err(error)?;
        if let Some(z) = self.z_transfer() {
            z.write_le(writer)?;
        }
        Ok(())
    }
}
