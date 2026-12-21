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
use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature as MlDsaSignature, SigningKey, VerifyingKey};
pub use p521::ecdsa::SigningKey as P521SigningKey;
use p521::ecdsa::{
    Signature as P521Signature,
    VerifyingKey as P521VerifyingKey,
    signature::{MultipartSigner, MultipartVerifier},
};

use snarkvm_console_network::Network;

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
    LongBech32m,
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

const T_ADDRESS_BYTES: usize = 1 + 64;
pub(super) const HRP: bech32::Hrp = bech32::Hrp::parse_unchecked("aleo");
const ML_DSA_65: u8 = 0x01;
const ML_DSA_65_PUBLIC_KEY_BYTES: usize = 1952;
const P521: u8 = 0x02;
const OWNER_DOMAIN: &[u8] = b"aleo/pq/owner-action/v1";
const BUILTIN_CALL_DOMAIN: &[u8] = b"aleo/builtin/v1";

/// An ML-DSA-65 signing key derived from a FIPS 204 key-generation seed.
pub struct MlDsa65SigningKey(SigningKey<MlDsa65>);

impl MlDsa65SigningKey {
    /// Generates a fresh signing key and clears its temporary seed.
    pub fn generate<R: crate::Rng + crate::CryptoRng>(rng: &mut R) -> Self {
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        rng.fill_bytes(seed.as_mut());
        Self::from_seed(&seed)
    }

    /// Derives a signing key from a 32-byte secret seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_seed(seed.into()))
    }

    /// Returns the canonical 1,952-byte FIPS 204 public key.
    pub fn public_key(&self) -> [u8; 1952] {
        self.0.as_ref().encode().into()
    }

    /// Signs an application-defined action containing the target, operation and replay protection.
    pub fn sign_owner_action<N: Network>(&self, genesis: N::BlockHash, intent: &[u8]) -> Result<[u8; 3309]> {
        sign_ml_dsa_65_with_context(self, &owner_message::<N>(genesis, intent)?, OWNER_DOMAIN)
    }
}

fn owner_message<N: Network>(genesis: N::BlockHash, intent: &[u8]) -> Result<Vec<u8>> {
    ensure!(!intent.is_empty(), "Missing owner action");
    let mut message = N::ID.to_bytes_le()?;
    genesis.write_le(&mut message)?;
    message.extend_from_slice(intent);
    Ok(message)
}

/// Signs the canonical unsigned body with pure ML-DSA-65 and the built-in-call context.
pub fn sign_ml_dsa_65_builtin_call(key: &MlDsa65SigningKey, unsigned_body: &[u8]) -> Result<[u8; 3309]> {
    sign_ml_dsa_65_with_context(key, unsigned_body, BUILTIN_CALL_DOMAIN)
}

pub(super) fn sign_ml_dsa_65_with_context(
    key: &MlDsa65SigningKey,
    message: &[u8],
    context: &[u8],
) -> Result<[u8; 3309]> {
    let signature = key
        .0
        .expanded_key()
        .sign_deterministic(message, context)
        .map_err(|_| anyhow!("Failed to sign with ML-DSA-65"))?;
    Ok(signature.encode().into())
}

/// Returns the canonical 67-byte compressed SEC1 public key.
pub fn p521_builtin_public_key(key: &P521SigningKey) -> [u8; 67] {
    let point = key.verifying_key().to_sec1_point(true);
    let mut public_key = [0; 67];
    public_key.copy_from_slice(point.as_bytes());
    public_key
}

/// Signs the built-in-call domain followed by the canonical unsigned body with ECDSA P-521/SHA-512.
/// The result is the fixed-width, big-endian concatenation of r and low-s (66 bytes each).
pub fn sign_p521_builtin_call(key: &P521SigningKey, unsigned_body: &[u8]) -> Result<[u8; 132]> {
    sign_p521_with_domain(key, unsigned_body, BUILTIN_CALL_DOMAIN)
}

pub(super) fn sign_p521_with_domain(key: &P521SigningKey, message: &[u8], domain: &[u8]) -> Result<[u8; 132]> {
    let signature: P521Signature = key.try_multipart_sign(&[domain, message])?;
    Ok(signature.normalize_s().to_bytes().into())
}

pub(super) fn parse_p521_public_key(public_key: &[u8]) -> Result<P521VerifyingKey> {
    ensure!(
        public_key.len() == 67 && matches!(public_key[0], 0x02 | 0x03),
        "Expected a compressed 67-byte P-521 public key"
    );
    Ok(P521VerifyingKey::from_sec1_bytes(public_key)?)
}

pub(super) fn parse_p521_signature(signature: &[u8]) -> Result<P521Signature> {
    let signature = P521Signature::from_slice(signature)?;
    ensure!(signature == signature.normalize_s(), "Expected a low-s P-521 signature");
    Ok(signature)
}

pub(super) fn parse_ml_dsa_65_signature(signature: &[u8]) -> Result<MlDsaSignature<MlDsa65>> {
    MlDsaSignature::try_from(signature).map_err(|_| anyhow!("Invalid ML-DSA-65 signature encoding"))
}

fn verify_p521_signature(key: &P521VerifyingKey, message: &[u8], domain: &[u8], signature: &[u8]) -> Result<()> {
    Ok(key.multipart_verify(&[domain, message], &parse_p521_signature(signature)?)?)
}

/// A V1 transparent address containing a signature scheme and the BLAKE2b-512 digest of the tagged public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TAddress([u8; T_ADDRESS_BYTES]);

impl TAddress {
    /// The size of the canonical binary address in bytes.
    pub const SIZE_IN_BYTES: usize = T_ADDRESS_BYTES;
    pub const TEXT_LENGTH: usize = 115;

    /// Derives an address from the FIPS 204 encoding of an ML-DSA-65 public key.
    pub fn from_ml_dsa_65_public_key(public_key: &[u8]) -> Result<Self> {
        ensure!(public_key.len() == ML_DSA_65_PUBLIC_KEY_BYTES, "Expected a 1952-byte ML-DSA-65 public key");
        Ok(Self::from_tagged_public_key(ML_DSA_65, public_key))
    }

    /// Checks an application owner action for a directly held ML-DSA identity.
    pub fn verify_owner_action<N: Network>(
        &self,
        genesis: N::BlockHash,
        public_key: &[u8],
        intent: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        self.verify_ml_dsa_65_with_context(public_key, &owner_message::<N>(genesis, intent)?, OWNER_DOMAIN, signature)
    }

    /// Verifies a pure ML-DSA-65 built-in-call signature against this account address.
    pub fn verify_ml_dsa_65_builtin_call(
        &self,
        public_key: &[u8],
        unsigned_body: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        self.verify_ml_dsa_65_with_context(public_key, unsigned_body, BUILTIN_CALL_DOMAIN, signature)
    }

    pub(super) fn verify_ml_dsa_65_with_context(
        &self,
        public_key: &[u8],
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        ensure!(*self == Self::from_ml_dsa_65_public_key(public_key)?, "ML-DSA-65 key does not match the t-address");
        let public_key = EncodedVerifyingKey::<MlDsa65>::try_from(public_key)
            .map_err(|_| anyhow!("Invalid ML-DSA-65 public key length"))?;
        let signature = parse_ml_dsa_65_signature(signature)?;
        let key = VerifyingKey::decode(&public_key);
        ensure!(key.verify_with_context(message, context, &signature), "Invalid ML-DSA-65 signature");
        Ok(())
    }

    /// Derives an account address from the canonical compressed SEC1 encoding of a P-521 public key.
    pub fn from_p521_public_key(public_key: &[u8]) -> Result<Self> {
        parse_p521_public_key(public_key)?;
        Ok(Self::from_tagged_public_key(P521, public_key))
    }

    /// Verifies a fixed-width, low-s P-521 built-in-call signature against this account address.
    /// The caller supplies the canonical unsigned body, including its network and genesis binding.
    pub fn verify_p521_builtin_call(&self, public_key: &[u8], unsigned_body: &[u8], signature: &[u8]) -> Result<()> {
        let key = parse_p521_public_key(public_key)?;
        ensure!(*self == Self::from_tagged_public_key(P521, public_key), "P-521 key does not match the t-address");
        verify_p521_signature(&key, unsigned_body, BUILTIN_CALL_DOMAIN, signature)
    }

    pub(super) fn verify_p521_signer(
        public_key: &[u8],
        message: &[u8],
        domain: &[u8],
        signature: &[u8],
    ) -> Result<Self> {
        let key = parse_p521_public_key(public_key)?;
        verify_p521_signature(&key, message, domain, signature)?;
        Ok(Self::from_tagged_public_key(P521, public_key))
    }

    fn from_tagged_public_key(scheme: u8, public_key: &[u8]) -> Self {
        let digest = Blake2b512::new().chain_update([scheme]).chain_update(public_key).finalize();
        Self::from_tagged_digest(scheme, digest.into())
    }

    pub(super) fn from_ml_dsa_65_digest(digest: [u8; 64]) -> Self {
        Self::from_tagged_digest(ML_DSA_65, digest)
    }

    fn from_tagged_digest(scheme: u8, digest: [u8; 64]) -> Self {
        let mut bytes = [0; T_ADDRESS_BYTES];
        bytes[0] = scheme;
        bytes[1..].copy_from_slice(&digest);
        Self(bytes)
    }

    /// Returns whether this address commits to an ML-DSA-65 public key.
    pub const fn is_ml_dsa_65(&self) -> bool {
        self.0[0] == ML_DSA_65
    }

    /// Returns whether this address commits to a P-521 public key.
    pub const fn is_p521(&self) -> bool {
        self.0[0] == P521
    }

    /// Returns the canonical binary address used as the transparent account key.
    pub const fn as_bytes(&self) -> &[u8; T_ADDRESS_BYTES] {
        &self.0
    }
}

impl TryFrom<[u8; T_ADDRESS_BYTES]> for TAddress {
    type Error = Error;

    fn try_from(bytes: [u8; T_ADDRESS_BYTES]) -> Result<Self> {
        ensure!(matches!(bytes[0], ML_DSA_65 | P521), "Unsupported t-address scheme: {}", bytes[0]);
        Ok(Self(bytes))
    }
}

impl Display for TAddress {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        bech32::encode_lower_to_fmt::<LongBech32m, _>(f, HRP, self.as_bytes()).map_err(|_| fmt::Error)
    }
}

impl FromStr for TAddress {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        ensure!(text.len() == Self::TEXT_LENGTH, "Invalid t-address length");
        let checked = bech32::primitives::decode::CheckedHrpstring::new::<LongBech32m>(text)?;
        ensure!(checked.hrp() == HRP, "Invalid t-address prefix");
        checked.validate_segwit_padding()?;
        let bytes =
            checked.byte_iter().collect_array().ok_or_else(|| anyhow!("Expected {T_ADDRESS_BYTES} t-address bytes"))?;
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
        let mut bytes = [0; T_ADDRESS_BYTES];
        reader.read_exact(&mut bytes)?;
        Self::try_from(bytes).map_err(|err| IoError::new(ErrorKind::InvalidData, err))
    }

    fn from_bytes_le(bytes: &[u8]) -> Result<Self> {
        Self::try_from(<[u8; T_ADDRESS_BYTES]>::try_from(bytes)?)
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
            FromBytesDeserializer::<Self>::deserialize(deserializer, "t-address", T_ADDRESS_BYTES)
        }
    }
}
