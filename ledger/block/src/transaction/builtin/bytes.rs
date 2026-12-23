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

impl<N: Network> ToBytes for IntentBody<N> {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        CALL_VERSION.write_le(&mut writer)?;
        self.network.write_le(&mut writer)?;
        self.genesis.write_le(&mut writer)?;
        match &self.action {
            IntentAction::ProtocolVote(vote) => {
                vote.check_entries().map_err(error)?;
                PROTOCOL_VOTE_TAG.write_le(&mut writer)?;
                vote.write_arguments(&mut writer)?;
            }
            IntentAction::Call(call) => call.write_le(&mut writer)?,
        }
        self.salt.write_le(&mut writer)?;
        self.state_root.write_le(&mut writer)?;
        self.expires_at.write_le(&mut writer)?;
        self.base_fee.write_le(&mut writer)?;
        self.priority_fee.write_le(&mut writer)?;
        self.signer.kind().write_le(&mut writer)?;
        self.signer.write_identity(writer)
    }
}

impl<N: Network> IntentBody<N> {
    pub fn read_body<R: Read>(domain: ProoflessDomain, mut reader: R) -> IoResult<Self> {
        if u8::read_le(&mut reader)? != CALL_VERSION {
            return Err(error("Invalid built-in call version"));
        }
        let network = u16::read_le(&mut reader)?;
        let genesis = N::BlockHash::read_le(&mut reader)?;
        let action = match domain {
            ProoflessDomain::Builtin => {
                if u8::read_le(&mut reader)? != PROTOCOL_VOTE_TAG {
                    return Err(error("Unknown built-in tag"));
                }
                IntentAction::ProtocolVote(Box::new(ProtocolVote::read_arguments(&mut reader)?))
            }
            ProoflessDomain::Execution => IntentAction::Call(ProoflessCall::read_le(&mut reader)?),
        };
        let salt = <[u8; 32]>::read_le(&mut reader)?;
        let state_root = N::StateRoot::read_le(&mut reader)?;
        let expires_at = u32::read_le(&mut reader)?;
        let base_fee = u64::read_le(&mut reader)?;
        let priority_fee = u64::read_le(&mut reader)?;
        let signer_kind = u8::read_le(&mut reader)?;
        let signer = BuiltinAddress::read_identity(signer_kind, reader)?;
        Ok(Self { network, genesis, state_root, expires_at, base_fee, priority_fee, salt, signer, action })
    }

    pub fn from_body_bytes(domain: ProoflessDomain, mut bytes: &[u8]) -> Result<Self> {
        let body = Self::read_body(domain, &mut bytes)?;
        ensure!(bytes.is_empty(), "Trailing bytes in intent body");
        Ok(body)
    }
}

impl<N: Network> IntentAuthorization<N> {
    pub(super) fn read_le<R: Read>(signer: BuiltinAddress<N>, mut reader: R) -> IoResult<Self> {
        let tag = u8::read_le(&mut reader)?;
        match (tag, signer) {
            (LEGACY_AUTH, BuiltinAddress::Legacy(address)) => {
                if Address::read_le(&mut reader)? != address {
                    return Err(error("Legacy authorization address does not match the signer"));
                }
                Ok(Self::Legacy(Signature::read_le(reader)?))
            }
            (1, BuiltinAddress::Transparent(address)) => {
                if TAddress::read_le(&mut reader)? != address {
                    return Err(error("New authorization address does not match the signer"));
                }
                Ok(Self::Transparent(IdentitySignature::read_le(reader)?))
            }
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
            (Self::Transparent(sig), BuiltinAddress::Transparent(address)) => {
                1u8.write_le(&mut writer)?;
                address.write_le(&mut writer)?;
                sig.write_le(writer)
            }
            _ => Err(error("Built-in authorization does not match the signer")),
        }
    }
}

impl<N: Network> SignedIntent<N> {
    pub(in crate::transaction) fn read_unverified<R: Read>(domain: ProoflessDomain, mut reader: R) -> IoResult<Self> {
        let body = IntentBody::read_body(domain, &mut reader)?;
        let authorization = IntentAuthorization::read_le(body.signer, &mut reader)?;
        Ok(Self { body, authorization })
    }
}

impl<N: Network> ToBytes for SignedIntent<N> {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        self.body.write_le(&mut writer)?;
        self.authorization.write_le(self.body.signer, writer)
    }
}

impl<N: Network> ToBytes for ProoflessCall<N> {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        if self.inputs.len() > N::MAX_INPUTS {
            return Err(error(format!("A proof-less call holds at most {} inputs", N::MAX_INPUTS)));
        }
        self.program_id.write_le(&mut writer)?;
        self.edition.write_le(&mut writer)?;
        self.function_name.write_le(&mut writer)?;
        u8::try_from(self.inputs.len()).map_err(error)?.write_le(&mut writer)?;
        self.inputs.iter().try_for_each(|input| input.write_le(&mut writer))
    }
}

impl<N: Network> FromBytes for ProoflessCall<N> {
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        let program_id = ProgramID::read_le(&mut reader)?;
        let edition = u16::read_le(&mut reader)?;
        let function_name = Identifier::read_le(&mut reader)?;
        let num_inputs = u8::read_le(&mut reader)?;
        if usize::from(num_inputs) > N::MAX_INPUTS {
            return Err(error(format!("A proof-less call holds at most {} inputs", N::MAX_INPUTS)));
        }
        let inputs = (0..num_inputs).map(|_| Plaintext::read_le(&mut reader)).collect::<IoResult<Vec<_>>>()?;
        Ok(Self { program_id, edition, function_name, inputs })
    }
}
