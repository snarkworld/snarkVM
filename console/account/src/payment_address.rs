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
use ml_kem::ml_kem_768::EncapsulationKey;
use snarkvm_console_network::{MerklePath, Network};

use crate::{
    Address,
    AliasRegistry,
    Deserialize,
    Deserializer,
    Display,
    Error,
    Field,
    Formatter,
    FromBits,
    FromBytes,
    FromBytesDeserializer,
    FromStr,
    IoResult,
    Itertools,
    LongBech32m,
    MlDsa65SigningKey,
    Read,
    Result,
    Serialize,
    Serializer,
    SizeInDataBits,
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
    t_address::{HRP, sign_ml_dsa_65_with_context},
};

const BINDING_DOMAIN: &[u8] = b"aleo/pq/encryption-key/v1";

/// A private payment destination. Its signing identity is the public account key.
/// The recipient must authenticate the complete address to the sender.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZAddress {
    identity: TAddress,
    encryption_key: [u8; 1184],
}

impl ZAddress {
    pub const SIZE_IN_BYTES: usize = TAddress::SIZE_IN_BYTES + 1184;
    pub const TEXT_LENGTH: usize = 2010;

    /// Checks the FIPS 203 ML-KEM-768 encapsulation key encoding.
    pub fn new(identity: TAddress, encryption_key: [u8; 1184]) -> Result<Self> {
        EncapsulationKey::new((&encryption_key).into()).map_err(|_| anyhow!("Invalid ML-KEM-768 encapsulation key"))?;
        Ok(Self { identity, encryption_key })
    }

    /// Returns the public account shared by all encryption keys for this signer.
    pub const fn signing_identity(&self) -> TAddress {
        self.identity
    }

    pub const fn encryption_key(&self) -> &[u8; 1184] {
        &self.encryption_key
    }

    /// Commits to the canonical ML-KEM key independently of its owner for duplicate detection.
    pub fn sharing_digest(&self) -> [u8; 64] {
        Blake2b512::new().chain_update(b"aleo/pq/sharing/v1").chain_update(self.encryption_key).finalize().into()
    }

    /// The signing digest in a directory entry excludes the scheme tag.
    pub fn key_digest(&self) -> Result<[u8; 64]> {
        ensure!(self.identity.is_ml_dsa_65(), "Expected an ML-DSA-65 account");
        Ok(self.identity.as_bytes()[1..].try_into()?)
    }

    /// Checks a directory or off-chain response against the expected post-window owner.
    pub fn from_account_parts<N: Network>(
        owner: Address<N>,
        key_digest: [u8; 64],
        sharing_key: [u8; 1184],
    ) -> Result<Self> {
        let destination = Self::new(TAddress::from_ml_dsa_65_digest(key_digest), sharing_key)?;
        ensure!(destination.derived_address::<N>()? == owner, "Incorrect derived account");
        Ok(destination)
    }

    /// The public identifier of a post-window account is the same on every chain.
    pub fn derived_address<N: Network>(&self) -> Result<Address<N>> {
        Self::derive_account::<N>(self.identity, self.sharing_digest())
    }

    /// Wallets passing a chain context derive the same identifier as offline recipients.
    pub fn account_address<N: Network>(&self, _genesis: N::BlockHash) -> Result<Address<N>> {
        self.derived_address::<N>()
    }

    /// Public transactions need only the two key digests.
    pub fn derive_account<N: Network>(signer: TAddress, sharing: [u8; 64]) -> Result<Address<N>> {
        Ok(Address::new(N::hash_to_group_psd8(&Self::account_fields::<N>(signer, sharing)?)?))
    }

    /// Packs the ordered 1024 bits of the signing and sharing digests without field reduction.
    pub fn account_fields<N: Network>(signer: TAddress, sharing: [u8; 64]) -> Result<[Field<N>; 5]> {
        ensure!(signer.is_ml_dsa_65(), "Expected an ML-DSA-65 account");
        let mut bits = (&signer.as_bytes()[1..]).to_bits_le();
        sharing.write_bits_le(&mut bits);
        let fields =
            bits.chunks(Field::<N>::size_in_data_bits()).map(Field::from_bits_le).collect::<Result<Vec<_>>>()?;
        fields.try_into().map_err(|_| anyhow!("Invalid account digest width"))
    }

    /// Checks a migrated directory entry against a root obtained independently from the chain.
    pub fn verify_migration<N: Network>(
        &self,
        genesis: N::BlockHash,
        owner: Address<N>,
        root: Field<N>,
        path: &MerklePath<N, 32>,
    ) -> Result<()> {
        let leaf = AliasRegistry::<N>::migration_leaf(genesis, owner, self.identity, self.sharing_digest())?;
        ensure!(N::verify_merkle_path_psd(path, &root, &leaf), "Invalid account migration proof");
        Ok(())
    }

    fn binding_message<N: Network>(&self, genesis: N::BlockHash, revision: u64) -> Result<Vec<u8>> {
        let mut message = N::ID.to_bytes_le()?;
        genesis.write_le(&mut message)?;
        revision.write_le(&mut message)?;
        self.write_le(&mut message)?;
        Ok(message)
    }

    /// Attests to the full destination for a sender who knows the signing identity.
    pub fn sign_binding<N: Network>(
        &self,
        genesis: N::BlockHash,
        revision: u64,
        key: &MlDsa65SigningKey,
    ) -> Result<[u8; 3309]> {
        ensure!(self.identity == TAddress::from_ml_dsa_65_public_key(&key.public_key())?, "Wrong destination signer");
        sign_ml_dsa_65_with_context(key, &self.binding_message::<N>(genesis, revision)?, BINDING_DOMAIN)
    }

    /// Checks a directory response against the expected owner and an independently trusted revision.
    pub fn verify_binding<N: Network>(
        &self,
        genesis: N::BlockHash,
        revision: u64,
        owner: TAddress,
        public_key: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        ensure!(self.identity == owner, "Unexpected payment destination");
        owner.verify_ml_dsa_65_with_context(
            public_key,
            &self.binding_message::<N>(genesis, revision)?,
            BINDING_DOMAIN,
            signature,
        )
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
        Self::from_bytes_le(&checked.byte_iter().collect_vec())
    }
}

impl ToBytes for ZAddress {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        self.identity.write_le(&mut writer)?;
        writer.write_all(&self.encryption_key)
    }
}

impl FromBytes for ZAddress {
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        let identity = TAddress::read_le(&mut reader)?;
        let mut key = [0; 1184];
        reader.read_exact(&mut key)?;
        Self::new(identity, key).map_err(|err| IoError::new(ErrorKind::InvalidData, err))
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

/// A wallet input for a public transfer or a private output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaymentAddress<N: Network> {
    Legacy(Address<N>),
    Short(TAddress),
    Long(Box<ZAddress>),
}

impl<N: Network> PaymentAddress<N> {
    /// Returns the transparent mapping key when the destination carries one.
    pub fn signing_identity(&self) -> Option<TAddress> {
        match self {
            Self::Legacy(_) => None,
            Self::Short(identity) => Some(*identity),
            Self::Long(address) => Some(address.signing_identity()),
        }
    }

    /// Requires the recipient's encryption material before building a private output.
    pub fn private_destination(&self) -> Result<&ZAddress> {
        match self {
            Self::Long(address) => Ok(address),
            _ => Err(anyhow!("Request an authenticated long address for this private payment")),
        }
    }
}

impl<N: Network> FromStr for PaymentAddress<N> {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        match text.len() {
            63 => {
                let address: Address<N> = text.parse()?;
                ensure!(address.to_string() == text, "Noncanonical legacy address");
                Ok(Self::Legacy(address))
            }
            TAddress::TEXT_LENGTH => Ok(Self::Short(text.parse()?)),
            ZAddress::TEXT_LENGTH => Ok(Self::Long(Box::new(text.parse()?))),
            _ => Err(anyhow!("Invalid payment address length")),
        }
    }
}

impl<N: Network> Display for PaymentAddress<N> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Legacy(address) => Display::fmt(address, f),
            Self::Short(address) => Display::fmt(address, f),
            Self::Long(address) => Display::fmt(address, f),
        }
    }
}
