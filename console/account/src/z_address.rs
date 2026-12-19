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
use snarkvm_console_network::MainnetV0;
use std::collections::BTreeMap;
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
    KemBinding,
    LongBech32m,
    Read,
    Result,
    Rng,
    Serialize,
    Serializer,
    TAddress,
    ToBits,
    ToBytes,
    ToBytesSerializer,
    Write,
    anyhow,
    bech32,
    de,
    ensure,
    fmt,
    t_address::{ML_DSA_65, ML_DSA_65_PUBLIC_KEY_BYTES, P521, parse_p521_public_key},
};
use snarkvm_console_network::prelude::*;

const HRP: bech32::Hrp = bech32::Hrp::parse_unchecked("aleo");
const ML_KEM_768: u8 = 1;
const VIEW_KEY_BYTES: usize = 1184;

/// The wallet key for decrypting incoming notes and tracking their serial numbers.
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

    /// Derives an independent serial-number secret from the wallet backup.
    pub(crate) fn serial_key<N: Network>(&self) -> Result<Field<N>> {
        let mut material =
            Blake2b512::new().chain_update(b"aleo/z/serial-key/v1").chain_update(self.to_seed()?.as_slice()).finalize();
        let secret = Field::new(N::Field::from_bytes_le_mod_order(&material));
        material.as_mut_slice().zeroize();
        Ok(secret)
    }

    /// Public commitment supplied to senders alongside the encryption key.
    pub fn serial_commitment(&self) -> Result<[u8; 32]> {
        let commitment = MainnetV0::hash_psd4(&[
            Field::new_domain_separator(crate::ZOpening::<MainnetV0>::KEY_DOMAIN),
            self.serial_key()?,
        ])?;
        commitment.to_bytes_le()?.try_into().map_err(|_| anyhow!("Invalid serial commitment"))
    }

    /// Returns the complete FIPS 203 encapsulation key.
    pub fn public_key(&self) -> [u8; VIEW_KEY_BYTES] {
        self.0.encapsulation_key().to_bytes().into()
    }
}

/// A self-contained private destination. The signing algorithm is committed inside the spend hash.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ZAddress {
    identity: TAddress,
    kem: KemBinding,
    spend: [u8; 64],
    serial: [u8; 32],
    ek_hash: [u8; 32],
    view: [u8; VIEW_KEY_BYTES],
}

impl ZAddress {
    pub const SIZE_IN_BYTES: usize = 65 + 64 + 1 + 32 + VIEW_KEY_BYTES;
    pub const TEXT_LENGTH: usize = 5 + (Self::SIZE_IN_BYTES * 8).div_ceil(5) + 6;

    /// Combines a compressed SEC1 P-521 public key with the recipient's ML-KEM-768 public key.
    pub fn from_p521_public_key(public_key: &[u8], view: &[u8; VIEW_KEY_BYTES], serial: [u8; 32]) -> Result<Self> {
        parse_p521_public_key(public_key)?;
        Self::new(TAddress::spend_hash(P521, public_key), *view, serial)
    }

    /// Combines a FIPS 204 ML-DSA-65 public key with the recipient's ML-KEM-768 public key.
    pub fn from_ml_dsa_65_public_key(public_key: &[u8], view: &[u8; VIEW_KEY_BYTES], serial: [u8; 32]) -> Result<Self> {
        ensure!(public_key.len() == ML_DSA_65_PUBLIC_KEY_BYTES, "Expected a 1952-byte ML-DSA-65 public key");
        Self::new(TAddress::spend_hash(ML_DSA_65, public_key), *view, serial)
    }

    pub const fn identity(&self) -> TAddress {
        self.identity
    }

    pub const fn kem_binding(&self) -> KemBinding {
        self.kem
    }

    pub(crate) fn check_p521(&self, key: &[u8; 67]) -> Result<()> {
        ensure!(self.spend == TAddress::spend_hash(P521, key), "Unexpected P-521 spend key");
        Ok(())
    }

    pub(crate) fn check_ml_dsa_65(&self, key: &[u8; ML_DSA_65_PUBLIC_KEY_BYTES]) -> Result<()> {
        ensure!(self.spend == TAddress::spend_hash(ML_DSA_65, key), "Unexpected ML-DSA-65 spend key");
        Ok(())
    }

    fn new(spend: [u8; 64], view: [u8; VIEW_KEY_BYTES], serial: [u8; 32]) -> Result<Self> {
        let commitment = Field::<MainnetV0>::from_bytes_le(&serial)?;
        ensure!(!commitment.is_zero() && commitment.to_bytes_le()? == serial, "Invalid serial commitment");
        let ek_hash = sha3(&view)?;
        let kem = KemBinding::from_receiving_keys(ek_hash, serial)?;
        let address = Self { identity: TAddress::from_spend(&spend, kem), kem, spend, serial, ek_hash, view };
        address.encapsulation_key()?;
        Ok(address)
    }

    pub const fn serial_commitment(&self) -> [u8; 32] {
        self.serial
    }

    pub(crate) const fn ek_hash(&self) -> [u8; 32] {
        self.ek_hash
    }

    pub(crate) fn encapsulation_key(&self) -> Result<EncapsulationKey> {
        EncapsulationKey::new((&self.view).into()).map_err(|_| anyhow!("Invalid ML-KEM-768 encapsulation key"))
    }

    /// Commits the short identity to a single circuit field.
    pub fn owner<N: Network>(&self) -> Result<Field<N>> {
        N::hash_bhp1024(&self.identity.as_bytes().to_bits_le())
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
        self.identity.write_le(&mut writer)?;
        writer.write_all(&self.spend)?;
        writer.write_all(&[ML_KEM_768])?;
        writer.write_all(&self.serial)?;
        writer.write_all(&self.view)
    }
}

impl FromBytes for ZAddress {
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        let identity = TAddress::read_le(&mut reader)?;
        let mut spend = [0; 64];
        reader.read_exact(&mut spend)?;
        if u8::read_le(&mut reader)? != ML_KEM_768 {
            return Err(IoError::new(ErrorKind::InvalidData, "Unsupported z-address view scheme"));
        }
        let serial = <[u8; 32]>::read_le(&mut reader)?;
        let mut view = [0; VIEW_KEY_BYTES];
        reader.read_exact(&mut view)?;
        let address = Self::new(spend, view, serial).map_err(|err| IoError::new(ErrorKind::InvalidData, err))?;
        if address.identity != identity {
            return Err(IoError::new(ErrorKind::InvalidData, "Encryption key does not match identity"));
        }
        Ok(address)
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

/// Request-local public delivery material. Only the identity is a program value.
#[derive(Default)]
pub struct DeliveryKeys(BTreeMap<TAddress, ZAddress>);

impl DeliveryKeys {
    pub fn insert(&mut self, address: ZAddress) -> Result<TAddress> {
        let id = address.identity();
        ensure!(self.0.get(&id).is_none_or(|old| old == &address), "Conflicting delivery address");
        self.0.insert(id, address);
        Ok(id)
    }

    pub fn resolve(&self, owner: TAddress) -> Result<&ZAddress> {
        self.0.get(&owner).ok_or_else(|| anyhow!("Missing encryption key for record owner"))
    }
}

fn sha3(bytes: &[u8]) -> Result<[u8; 32]> {
    Vec::<u8>::from_bits_le(&MainnetV0::hash_sha3_256(&bytes.to_bits_le())?)?
        .try_into()
        .map_err(|_| anyhow!("Invalid SHA3 digest"))
}

impl KemBinding {
    /// The receiving hash commits to both the ML-KEM key digest and the serial public key.
    pub fn from_receiving_keys(ek_hash: [u8; 32], serial: [u8; 32]) -> Result<Self> {
        Ok(Self::ml_kem_768(sha3(&[b"aleo_receive".as_slice(), &ek_hash, &serial].concat())?))
    }
}
