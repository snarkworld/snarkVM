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
    IdentitySignature,
    KemBinding,
    MlDsa65SigningKey,
    P521SigningKey,
    PrivateKey,
    Signature,
    TAddress,
    ZSigningKey,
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
    Transparent(IdentitySignature),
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
                ValidatorIdentity::Transparent(TAddress::from_signer(ZSigningKey::P521(key), KemBinding::NONE))
            }
            Self::MlDsa65(key) => {
                ValidatorIdentity::Transparent(TAddress::from_signer(ZSigningKey::MlDsa65(key), KemBinding::NONE))
            }
        })
    }

    /// Signs a consensus message with this validator's key.
    pub fn sign<R: Rng + CryptoRng>(
        &self,
        context: &ValidatorSigningContext<'_, N>,
        rng: &mut R,
    ) -> Result<ValidatorSignature<N>> {
        self.sign_with_kem(context, KemBinding::NONE, rng)
    }

    /// Includes the validator's public encryption commitment in the signed transcript.
    pub fn sign_with_kem<R: Rng + CryptoRng>(
        &self,
        context: &ValidatorSigningContext<'_, N>,
        kem: KemBinding,
        rng: &mut R,
    ) -> Result<ValidatorSignature<N>> {
        ensure!(!matches!(self, Self::Legacy(_)) || kem == KemBinding::NONE, "Legacy validator with KEM binding");
        Ok(match self {
            Self::Legacy(key) => ValidatorSignature::Legacy(match context {
                ValidatorSigningContext::BatchAuthor { batch_id, .. }
                | ValidatorSigningContext::BatchEndorsement { batch_id, .. } => key.sign(&[*batch_id], rng)?,
                ValidatorSigningContext::PeerAuth { binding, .. } => key.sign_bytes(binding, rng)?,
            }),
            Self::P521(key) => ValidatorSignature::Transparent(IdentitySignature::sign(
                ZSigningKey::P521(key),
                kem,
                context.domain(),
                &context.transparent_message()?,
            )?),
            Self::MlDsa65(key) => ValidatorSignature::Transparent(IdentitySignature::sign(
                ZSigningKey::MlDsa65(key),
                kem,
                context.domain(),
                &context.transparent_message()?,
            )?),
        })
    }
}

impl<N: Network> ValidatorSignature<N> {
    /// Derives the claimed identity from the public key. Verification authenticates the claim.
    pub fn identity(&self) -> Result<ValidatorIdentity<N>> {
        Ok(match self {
            Self::Legacy(signature) => ValidatorIdentity::Legacy(signature.to_address()),
            Self::Transparent(sig) => ValidatorIdentity::Transparent(sig.identity()),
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
            Self::Transparent(sig) => {
                sig.verify(context.domain(), &context.transparent_message()?)?;
                Ok(ValidatorIdentity::Transparent(sig.identity()))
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
                Ok(Self::Transparent(IdentitySignature::read_tagged(tag, reader)?))
            }
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "Unknown validator signature scheme")),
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
        match self {
            Self::Legacy(signature) => {
                LEGACY.write_le(&mut writer)?;
                signature.write_le(writer)
            }
            Self::Transparent(sig) => {
                if N::CREDITS_T_STAKING_HEIGHT.is_none() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Transparent validator signatures require dev-network",
                    ));
                }
                sig.write_le(writer)
            }
        }
    }
}
