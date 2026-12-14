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

use sha2::{Digest, Sha256};

use crate::{
    Deserialize,
    Deserializer,
    Display,
    Error,
    Formatter,
    FromBytes,
    FromBytesDeserializer,
    FromStr,
    IoResult,
    Itertools,
    Read,
    Result,
    Serialize,
    Serializer,
    ToBytes,
    ToBytesSerializer,
    Write,
    anyhow,
    bech32,
    de,
    ensure,
    fmt,
};

const HRP: bech32::Hrp = bech32::Hrp::parse_unchecked("aleot");
const ML_DSA_65: u8 = 0x01;
const ML_DSA_65_PUBLIC_KEY_BYTES: usize = 1952;

/// A V1 transparent address. Its 33 bytes contain the signature scheme and the digest of its tagged public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TAddress([u8; 33]);

impl TAddress {
    /// Derives an address from the FIPS 204 encoding of an ML-DSA-65 public key.
    pub fn from_ml_dsa_65_public_key(public_key: &[u8]) -> Result<Self> {
        ensure!(public_key.len() == ML_DSA_65_PUBLIC_KEY_BYTES, "Expected a 1952-byte ML-DSA-65 public key");
        let digest = Sha256::new().chain_update([ML_DSA_65]).chain_update(public_key).finalize();
        let mut bytes = [0; 33];
        bytes[0] = ML_DSA_65;
        bytes[1..].copy_from_slice(&digest);
        Ok(Self(bytes))
    }

    /// Returns the canonical binary address used as the transparent account key.
    pub const fn as_bytes(&self) -> &[u8; 33] {
        &self.0
    }
}

impl TryFrom<[u8; 33]> for TAddress {
    type Error = Error;

    fn try_from(bytes: [u8; 33]) -> Result<Self> {
        ensure!(bytes[0] == ML_DSA_65, "Unsupported t-address scheme: {}", bytes[0]);
        Ok(Self(bytes))
    }
}

impl Display for TAddress {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        bech32::encode_lower_to_fmt::<bech32::Bech32m, _>(f, HRP, self.as_bytes()).map_err(|_| fmt::Error)
    }
}

impl FromStr for TAddress {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        ensure!(text.len() == 65, "Expected a 65-character t-address");
        let checked = bech32::primitives::decode::CheckedHrpstring::new::<bech32::Bech32m>(text)?;
        ensure!(checked.hrp() == HRP, "Invalid t-address prefix");
        // The 53 base32 symbols encode 264 address bits and one zero padding bit.
        checked.validate_segwit_padding()?;
        let bytes = checked.byte_iter().collect_array().ok_or_else(|| anyhow!("Expected 33 t-address bytes"))?;
        Self::try_from(bytes)
    }
}

impl ToBytes for TAddress {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        writer.write_all(self.as_bytes())
    }
}

impl FromBytes for TAddress {
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        let mut bytes = [0; 33];
        reader.read_exact(&mut bytes)?;
        Self::try_from(bytes).map_err(|err| IoError::new(ErrorKind::InvalidData, err))
    }

    fn from_bytes_le(bytes: &[u8]) -> Result<Self> {
        Self::try_from(<[u8; 33]>::try_from(bytes)?)
    }

    fn from_bytes_le_unchecked(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes_le(bytes)
    }
}

impl Serialize for TAddress {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.collect_str(self)
        } else {
            ToBytesSerializer::serialize(self, serializer)
        }
    }
}

impl<'de> Deserialize<'de> for TAddress {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            String::deserialize(deserializer)?.parse().map_err(de::Error::custom)
        } else {
            FromBytesDeserializer::<Self>::deserialize(deserializer, "t-address", 33)
        }
    }
}
