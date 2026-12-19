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

use std::io::{Error as IoError, ErrorKind};

use blake2::{Blake2b512, Digest};
use ml_kem::{
    Generate,
    KeyExport,
    ml_kem_768::{DecapsulationKey, EncapsulationKey},
};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    CryptoRng,
    Deserialize,
    Deserializer,
    Display,
    Error,
    Field,
    Formatter,
    FromBytes,
    FromBytesDeserializer,
    FromStr,
    IoResult,
    LongBech32m,
    Read,
    Result,
    Rng,
    Serialize,
    Serializer,
    ToBits,
    ToBytes,
    ToBytesSerializer,
    Write,
    anyhow,
    bech32,
    de,
    ensure,
    fmt,
    t_address::{ML_DSA_65_PUBLIC_KEY_BYTES, parse_p521_public_key},
};
use snarkvm_console_network::Network;

const HRP: bech32::Hrp = bech32::Hrp::parse_unchecked("aleoz");
const VERSION: u8 = 0;
const ML_KEM_768: u8 = 0;
const P521: u8 = 0;
const ML_DSA_65: u8 = 1;
const VIEW_KEY_BYTES: usize = 1184;

/// An ML-KEM-768 decapsulation key. This key grants read access only.
pub struct ZViewKey(pub(crate) DecapsulationKey);

impl ZViewKey {
    /// Generates an independent view key using a cryptographically secure RNG.
    pub fn generate<R: Rng + CryptoRng>(rng: &mut R) -> Self {
        Self(DecapsulationKey::generate_from_rng(rng))
    }

    /// Restores a view key from its uniformly random 64-byte FIPS 203 seed.
    pub fn from_seed(seed: &[u8; 64]) -> Self {
        Self(DecapsulationKey::from_seed((*seed).into()))
    }

    /// Exports secret backup material. Anyone with this seed can decrypt incoming records.
    pub fn to_seed(&self) -> Result<Zeroizing<[u8; 64]>> {
        let mut seed = self.0.to_seed().ok_or_else(|| anyhow!("Missing ML-KEM seed"))?;
        let backup = Zeroizing::new(seed.into());
        seed.as_mut_slice().zeroize();
        Ok(backup)
    }

    /// Returns the complete FIPS 203 encapsulation key.
    pub fn public_key(&self) -> [u8; VIEW_KEY_BYTES] {
        self.0.encapsulation_key().to_bytes().into()
    }
}

/// A self-contained private destination. The signing algorithm is committed inside the spend hash.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ZAddress {
    spend: [u8; 64],
    view: [u8; VIEW_KEY_BYTES],
}

impl ZAddress {
    pub const SIZE_IN_BYTES: usize = 1 + 64 + 1 + VIEW_KEY_BYTES;
    pub const TEXT_LENGTH: usize = 6 + (Self::SIZE_IN_BYTES * 8).div_ceil(5) + 6;

    /// Combines a compressed SEC1 P-521 public key with the recipient's ML-KEM-768 public key.
    pub fn from_p521_public_key(public_key: &[u8], view: &[u8; VIEW_KEY_BYTES]) -> Result<Self> {
        parse_p521_public_key(public_key)?;
        Self::new(Self::spend_hash(P521, public_key), *view)
    }

    /// Combines a FIPS 204 ML-DSA-65 public key with the recipient's ML-KEM-768 public key.
    pub fn from_ml_dsa_65_public_key(public_key: &[u8], view: &[u8; VIEW_KEY_BYTES]) -> Result<Self> {
        ensure!(public_key.len() == ML_DSA_65_PUBLIC_KEY_BYTES, "Expected a 1952-byte ML-DSA-65 public key");
        Self::new(Self::spend_hash(ML_DSA_65, public_key), *view)
    }

    pub fn p521_owner<N: Network>(key: &[u8; 67]) -> Result<Field<N>> {
        N::hash_bhp1024(&Self::spend_hash(P521, key).to_bits_le())
    }

    pub fn ml_dsa_65_owner<N: Network>(key: &[u8; 1952]) -> Result<Field<N>> {
        N::hash_bhp1024(&Self::spend_hash(ML_DSA_65, key).to_bits_le())
    }

    fn spend_hash(scheme: u8, key: &[u8]) -> [u8; 64] {
        Blake2b512::new()
            .chain_update(b"aleo_spend_public_key")
            .chain_update([scheme])
            .chain_update(key)
            .finalize()
            .into()
    }

    pub(crate) fn check_p521(&self, key: &[u8; 67]) -> Result<()> {
        ensure!(self.spend == Self::spend_hash(P521, key), "Unexpected P-521 spend key");
        Ok(())
    }

    pub(crate) fn check_ml_dsa_65(&self, key: &[u8; ML_DSA_65_PUBLIC_KEY_BYTES]) -> Result<()> {
        ensure!(self.spend == Self::spend_hash(ML_DSA_65, key), "Unexpected ML-DSA-65 spend key");
        Ok(())
    }

    fn new(spend: [u8; 64], view: [u8; VIEW_KEY_BYTES]) -> Result<Self> {
        let address = Self { spend, view };
        address.encapsulation_key()?;
        Ok(address)
    }

    pub(crate) fn encapsulation_key(&self) -> Result<EncapsulationKey> {
        EncapsulationKey::new((&self.view).into()).map_err(|_| anyhow!("Invalid ML-KEM-768 encapsulation key"))
    }

    /// Commits the v0 spend digest to a single circuit field.
    pub fn owner<N: Network>(&self) -> Result<Field<N>> {
        N::hash_bhp1024(&self.spend.to_bits_le())
    }

    /// Returns the domain-separated BLAKE2b-512 commitment to the signing public key.
    pub const fn spend_public_key(&self) -> &[u8; 64] {
        &self.spend
    }

    /// Returns the full ML-KEM-768 public key for offline encryption.
    pub const fn view_public_key(&self) -> &[u8; VIEW_KEY_BYTES] {
        &self.view
    }
}

impl Display for ZAddress {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let bytes = self.to_bytes_le().map_err(|_| fmt::Error)?;
        bech32::encode_lower_to_fmt::<LongBech32m, _>(f, HRP, &bytes).map_err(|_| fmt::Error)
    }
}

impl FromStr for ZAddress {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        ensure!(text.len() == Self::TEXT_LENGTH, "Invalid z-address length");
        let checked = bech32::primitives::decode::CheckedHrpstring::new::<LongBech32m>(text)?;
        ensure!(checked.hrp() == HRP, "Invalid z-address prefix");
        checked.validate_segwit_padding()?;
        Self::from_bytes_le(&checked.byte_iter().collect::<Vec<_>>())
    }
}

impl ToBytes for ZAddress {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        writer.write_all(&[VERSION])?;
        writer.write_all(&self.spend)?;
        writer.write_all(&[ML_KEM_768])?;
        writer.write_all(&self.view)
    }
}

impl FromBytes for ZAddress {
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        if u8::read_le(&mut reader)? != VERSION {
            return Err(IoError::new(ErrorKind::InvalidData, "Unsupported z-address version"));
        }
        let mut spend = [0; 64];
        reader.read_exact(&mut spend)?;
        if u8::read_le(&mut reader)? != ML_KEM_768 {
            return Err(IoError::new(ErrorKind::InvalidData, "Unsupported z-address view scheme"));
        }
        let mut view = [0; VIEW_KEY_BYTES];
        reader.read_exact(&mut view)?;
        Self::new(spend, view).map_err(|err| IoError::new(ErrorKind::InvalidData, err))
    }

    fn from_bytes_le(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() == Self::SIZE_IN_BYTES, "Invalid z-address size");
        Ok(Self::read_le(bytes)?)
    }

    fn from_bytes_le_unchecked(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes_le(bytes)
    }
}

impl Serialize for ZAddress {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.collect_str(self)
        } else {
            ToBytesSerializer::serialize(self, serializer)
        }
    }
}

impl<'de> Deserialize<'de> for ZAddress {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            String::deserialize(deserializer)?.parse().map_err(de::Error::custom)
        } else {
            FromBytesDeserializer::<Self>::deserialize(deserializer, "z-address", Self::SIZE_IN_BYTES)
        }
    }
}
