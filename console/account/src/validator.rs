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

use crate::{
    Address,
    ComputeKeyCache,
    Field,
    MlDsa65SigningKey,
    P521SigningKey,
    PrivateKey,
    Signature,
    TAddress,
    p521_builtin_public_key,
    t_address::{
        parse_ml_dsa_65_signature,
        parse_p521_public_key,
        parse_p521_signature,
        sign_ml_dsa_65_with_context,
        sign_p521_with_domain,
    },
};

use snarkvm_console_network::prelude::*;
use std::io;

const LEGACY: u8 = 0;
const ML_DSA_65: u8 = 1;
const P521: u8 = 2;

/// The account that is authorized to sign as a validator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ValidatorIdentity<N: Network> {
    Legacy(Address<N>),
    Transparent(TAddress),
}

impl<N: Network> ValidatorIdentity<N> {
    /// Returns the member index used by the committee and to deduplicate signatures.
    pub fn committee_address(&self) -> Result<Address<N>> {
        match self {
            Self::Legacy(address) => Ok(*address),
            Self::Transparent(address) => {
                let input = [b"aleo/credits_t/roster/v1".as_slice(), address.as_bytes()].concat();
                Ok(Address::new(N::hash_to_group_bhp512(&input.to_bits_le())?))
            }
        }
    }
}

/// The private key used to authorize a validator's consensus messages.
pub enum ValidatorSigningKey<N: Network> {
    Legacy(PrivateKey<N>),
    P521(Box<P521SigningKey>),
    MlDsa65(Box<MlDsa65SigningKey>),
}

/// An authorization for one consensus message.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ValidatorSignature<N: Network> {
    Legacy(Signature<N>),
    P521 { public_key: [u8; 67], signature: [u8; 132] },
    MlDsa65 { public_key: Box<[u8; 1952]>, signature: Box<[u8; 3309]> },
}

/// The chain and role of a consensus message, as determined by the verifier.
pub enum ValidatorSigningContext<'a, N: Network> {
    /// The author signs the complete canonical unsigned batch contents.
    BatchAuthor {
        genesis: N::BlockHash,
        committee_id: Field<N>,
        round: u64,
        batch_id: Field<N>,
        batch_preimage: &'a [u8],
    },
    /// The voter endorses the complete canonical unsigned batch contents.
    BatchEndorsement {
        genesis: N::BlockHash,
        committee_id: Field<N>,
        round: u64,
        batch_id: Field<N>,
        batch_preimage: &'a [u8],
    },
    /// The binding identifies the authenticated transport session.
    PeerAuth { genesis: N::BlockHash, binding: &'a [u8] },
}

impl<N: Network> ValidatorSigningContext<'_, N> {
    fn domain(&self) -> &'static [u8] {
        match self {
            Self::BatchAuthor { .. } => b"aleo/validator/batch-author/v1",
            Self::BatchEndorsement { .. } => b"aleo/validator/batch-endorsement/v1",
            Self::PeerAuth { .. } => b"aleo/validator/peer-auth/v1",
        }
    }

    fn transparent_message(&self) -> Result<Vec<u8>> {
        ensure!(N::CREDITS_T_STAKING_HEIGHT.is_some(), "Transparent validator signing requires dev-network");

        let mut message = Vec::new();
        N::ID.write_le(&mut message)?;
        match self {
            Self::BatchAuthor { genesis, committee_id, round, batch_id, batch_preimage }
            | Self::BatchEndorsement { genesis, committee_id, round, batch_id, batch_preimage } => {
                ensure!(!batch_preimage.is_empty(), "Missing canonical unsigned batch");
                genesis.write_le(&mut message)?;
                committee_id.write_le(&mut message)?;
                round.write_le(&mut message)?;
                batch_id.write_le(&mut message)?;
                u32::try_from(batch_preimage.len())?.write_le(&mut message)?;
                message.extend_from_slice(batch_preimage);
            }
            Self::PeerAuth { genesis, binding } => {
                genesis.write_le(&mut message)?;
                message.extend_from_slice(binding);
            }
        }
        Ok(message)
    }
}

impl<N: Network> ValidatorSigningKey<N> {
    /// Returns the public identity bound to this signing key.
    pub fn identity(&self) -> Result<ValidatorIdentity<N>> {
        Ok(match self {
            Self::Legacy(key) => ValidatorIdentity::Legacy(Address::try_from(key)?),
            Self::P521(key) => {
                ValidatorIdentity::Transparent(TAddress::from_p521_public_key(&p521_builtin_public_key(key))?)
            }
            Self::MlDsa65(key) => {
                ValidatorIdentity::Transparent(TAddress::from_ml_dsa_65_public_key(&key.public_key())?)
            }
        })
    }

    /// Signs a consensus message with this validator's key.
    pub fn sign<R: Rng + CryptoRng>(
        &self,
        context: &ValidatorSigningContext<'_, N>,
        rng: &mut R,
    ) -> Result<ValidatorSignature<N>> {
        Ok(match self {
            Self::Legacy(key) => ValidatorSignature::Legacy(match context {
                ValidatorSigningContext::BatchAuthor { batch_id, .. }
                | ValidatorSigningContext::BatchEndorsement { batch_id, .. } => key.sign(&[*batch_id], rng)?,
                ValidatorSigningContext::PeerAuth { binding, .. } => key.sign_bytes(binding, rng)?,
            }),
            Self::P521(key) => ValidatorSignature::P521 {
                public_key: p521_builtin_public_key(key),
                signature: sign_p521_with_domain(key, &context.transparent_message()?, context.domain())?,
            },
            Self::MlDsa65(key) => ValidatorSignature::MlDsa65 {
                public_key: Box::new(key.public_key()),
                signature: Box::new(sign_ml_dsa_65_with_context(
                    key,
                    &context.transparent_message()?,
                    context.domain(),
                )?),
            },
        })
    }
}

impl<N: Network> ValidatorSignature<N> {
    /// Derives the claimed identity from the public key. Verification authenticates the claim.
    pub fn identity(&self) -> Result<ValidatorIdentity<N>> {
        Ok(match self {
            Self::Legacy(signature) => ValidatorIdentity::Legacy(signature.to_address()),
            Self::P521 { public_key, .. } => {
                ValidatorIdentity::Transparent(TAddress::from_p521_public_key(public_key)?)
            }
            Self::MlDsa65 { public_key, .. } => {
                ValidatorIdentity::Transparent(TAddress::from_ml_dsa_65_public_key(public_key.as_slice())?)
            }
        })
    }

    /// Checks the signature and returns the authenticated validator identity.
    pub fn verify(&self, context: &ValidatorSigningContext<'_, N>) -> Result<ValidatorIdentity<N>> {
        match self {
            Self::Legacy(signature) => {
                let address = match context {
                    ValidatorSigningContext::BatchAuthor { batch_id, .. }
                    | ValidatorSigningContext::BatchEndorsement { batch_id, .. } => signature
                        .verify_and_recover_signer(&[*batch_id])
                        .ok_or_else(|| anyhow!("Invalid legacy batch signature"))?,
                    ValidatorSigningContext::PeerAuth { binding, .. } => {
                        let address = signature.to_address();
                        ensure!(signature.verify_bytes(&address, binding), "Invalid legacy peer signature");
                        address
                    }
                };
                Ok(ValidatorIdentity::Legacy(address))
            }
            Self::P521 { public_key, signature } => {
                let message = context.transparent_message()?;
                let address = TAddress::verify_p521_signer(public_key, &message, context.domain(), signature)?;
                Ok(ValidatorIdentity::Transparent(address))
            }
            Self::MlDsa65 { public_key, signature } => {
                let message = context.transparent_message()?;
                let address = TAddress::from_ml_dsa_65_public_key(public_key.as_slice())?;
                address.verify_ml_dsa_65_with_context(
                    public_key.as_slice(),
                    &message,
                    context.domain(),
                    signature.as_slice(),
                )?;
                Ok(ValidatorIdentity::Transparent(address))
            }
        }
    }

    /// Verifies the message and its binding to an expected validator identity.
    pub fn verify_for(&self, identity: &ValidatorIdentity<N>, context: &ValidatorSigningContext<'_, N>) -> Result<()> {
        ensure!(self.verify(context)? == *identity, "Validator signature does not match the expected identity");
        Ok(())
    }

    /// Returns the unwrapped signature in the legacy scheme.
    pub const fn as_legacy(&self) -> Option<&Signature<N>> {
        match self {
            Self::Legacy(signature) => Some(signature),
            _ => None,
        }
    }

    /// Reads a signed envelope using the supplied cache for any legacy compute key.
    pub fn read_le_with_cache<R: Read>(reader: R, unchecked: bool, cache: &mut ComputeKeyCache<N>) -> IoResult<Self> {
        Self::read_envelope(reader, |reader| Signature::read_le_with_cache(reader, unchecked, cache))
    }

    fn read_envelope<R: Read>(mut reader: R, read_legacy: impl FnOnce(R) -> IoResult<Signature<N>>) -> IoResult<Self> {
        match u8::read_le(&mut reader)? {
            LEGACY => Ok(Self::Legacy(read_legacy(reader)?)),
            tag @ (ML_DSA_65 | P521) => {
                if N::CREDITS_T_STAKING_HEIGHT.is_none() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Transparent validator signatures require dev-network",
                    ));
                }
                let signature = if tag == ML_DSA_65 {
                    let mut public_key = Box::new([0; 1952]);
                    let mut signature = Box::new([0; 3309]);
                    reader.read_exact(public_key.as_mut_slice())?;
                    reader.read_exact(signature.as_mut_slice())?;
                    Self::MlDsa65 { public_key, signature }
                } else {
                    let mut public_key = [0; 67];
                    let mut signature = [0; 132];
                    reader.read_exact(&mut public_key)?;
                    reader.read_exact(&mut signature)?;
                    Self::P521 { public_key, signature }
                };
                signature.check_encoding().map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                Ok(signature)
            }
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "Unknown validator signature scheme")),
        }
    }

    fn check_encoding(&self) -> Result<()> {
        match self {
            Self::Legacy(_) => Ok(()),
            Self::P521 { public_key, signature } => {
                ensure!(N::CREDITS_T_STAKING_HEIGHT.is_some(), "Transparent validator signatures require dev-network");
                parse_p521_public_key(public_key)?;
                parse_p521_signature(signature)?;
                Ok(())
            }
            Self::MlDsa65 { signature, .. } => {
                ensure!(N::CREDITS_T_STAKING_HEIGHT.is_some(), "Transparent validator signatures require dev-network");
                parse_ml_dsa_65_signature(signature.as_slice())?;
                Ok(())
            }
        }
    }
}

impl<N: Network> FromBytes for ValidatorSignature<N> {
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_envelope(reader, Signature::read_le)
    }

    fn from_bytes_le(mut bytes: &[u8]) -> Result<Self> {
        let signature = Self::read_le(&mut bytes)?;
        ensure!(bytes.is_empty(), "Unexpected bytes after validator signature");
        Ok(signature)
    }

    fn from_bytes_le_unchecked(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes_le(bytes)
    }
}

impl<N: Network> ToBytes for ValidatorSignature<N> {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        self.check_encoding().map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        match self {
            Self::Legacy(signature) => {
                LEGACY.write_le(&mut writer)?;
                signature.write_le(writer)
            }
            Self::P521 { public_key, signature } => {
                P521.write_le(&mut writer)?;
                writer.write_all(public_key)?;
                writer.write_all(signature)
            }
            Self::MlDsa65 { public_key, signature } => {
                ML_DSA_65.write_le(&mut writer)?;
                writer.write_all(public_key.as_slice())?;
                writer.write_all(signature.as_slice())
            }
        }
    }
}
