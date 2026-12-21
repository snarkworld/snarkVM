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

use aes_gcm::{
    Aes256Gcm,
    KeyInit,
    aead::{Aead, Payload},
};
use blake2::{Blake2b512, Digest};
use ml_kem::{
    Decapsulate,
    Encapsulate,
    Generate,
    KeyExport,
    SharedKey,
    ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey},
};
use zeroize::{Zeroize, Zeroizing};

use crate::{Address, Field, TAddress, ZAddress};
use snarkvm_console_network::prelude::*;

const HEADER: usize = 32 + 2;
const ENCAPSULATION: usize = 1088;
const NONCE: usize = 12;
const TAG: usize = 16;
const OUTPUT: usize = ENCAPSULATION + NONCE + TAddress::SIZE_IN_BYTES + 8 + TAG;

/// A wallet's ML-KEM-768 secret, independent of its signing key.
pub struct RecordDecryptionKey(DecapsulationKey);

impl RecordDecryptionKey {
    /// Restores a wallet from an independent, uniformly random FIPS 203 seed.
    pub fn from_seed(seed: &[u8; 64]) -> Self {
        Self(DecapsulationKey::from_seed((*seed).into()))
    }

    pub fn generate<R: CryptoRng + Rng>(rng: &mut R) -> Self {
        Self(DecapsulationKey::generate_from_rng(rng))
    }

    pub fn destination(&self, owner: TAddress) -> Result<ZAddress> {
        ZAddress::new(owner, self.0.encapsulation_key().to_bytes().into())
    }
}

/// A wallet envelope containing all encrypted outputs in settlement order.
/// The header is a 32-byte payment context and a little-endian output count.
pub struct PrivatePayment(Vec<u8>);

impl PrivatePayment {
    /// Seals a separate owner and microcredit amount for each recipient.
    /// The caller supplies a unique, chain-bound payment context and authenticated destinations.
    pub fn seal<R: CryptoRng + Rng>(context: [u8; 32], outputs: &[(&ZAddress, u64)], rng: &mut R) -> Result<Self> {
        ensure!(!outputs.is_empty(), "Missing private outputs");
        let count = u16::try_from(outputs.len())?;
        let mut bytes = Vec::with_capacity(HEADER + OUTPUT * outputs.len());
        bytes.extend_from_slice(&context);
        count.write_le(&mut bytes)?;
        for (index, (address, amount)) in (0..count).zip(outputs) {
            let key = EncapsulationKey::new(address.encryption_key().into())
                .map_err(|_| anyhow!("Invalid ML-KEM-768 encapsulation key"))?;
            let (kem, mut secret) = key.encapsulate_with_rng(rng);
            // Each 32-byte KEM secret keys exactly one AES-256-GCM invocation.
            let cipher = Aes256Gcm::new(&secret);
            secret.as_mut_slice().zeroize();
            let mut nonce = [0; NONCE];
            rng.fill_bytes(&mut nonce);
            let aad = Self::associated_data(&bytes[..HEADER], index, address, &kem)?;
            let mut plaintext = Zeroizing::new(address.signing_identity().to_bytes_le()?);
            amount.write_le(&mut *plaintext)?;
            let sealed = cipher
                .encrypt((&nonce).into(), Payload { msg: &plaintext, aad: &aad })
                .map_err(|_| anyhow!("Failed to seal private output"))?;
            bytes.extend_from_slice(&kem);
            bytes.extend_from_slice(&nonce);
            bytes.extend_from_slice(&sealed);
        }
        Ok(Self(bytes))
    }

    fn associated_data(header: &[u8], index: u16, destination: &ZAddress, kem: &[u8]) -> Result<Vec<u8>> {
        let mut aad = b"aleo/pq/output/v1".to_vec();
        aad.extend_from_slice(header);
        index.write_le(&mut aad)?;
        destination.write_le(&mut aad)?;
        aad.extend_from_slice(kem);
        Ok(aad)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Commits to every ciphertext, its position and the payment context.
    pub fn delivery_id(&self) -> [u8; 64] {
        Blake2b512::new().chain_update(b"aleo/pq/delivery/v1").chain_update(&self.0).finalize().into()
    }

    /// Checks the entire delivery against an ID authenticated separately by the application.
    pub fn decode(bytes: &[u8], expected_id: &[u8; 64]) -> Result<Self> {
        ensure!(bytes.len() >= HEADER, "Incomplete payment header");
        let count = u16::from_le_bytes(bytes[32..HEADER].try_into()?);
        ensure!(count > 0 && bytes.len() == HEADER + usize::from(count) * OUTPUT, "Invalid private delivery size");
        let payment = Self(bytes.to_vec());
        ensure!(payment.delivery_id() == *expected_id, "Unexpected private delivery");
        Ok(payment)
    }

    fn output(&self, index: u16) -> Result<&[u8]> {
        let start = HEADER + usize::from(index) * OUTPUT;
        self.0.get(start..start + OUTPUT).ok_or_else(|| anyhow!("Missing private output"))
    }

    /// Authenticates the full destination and returns the amount for a local wallet scan.
    pub fn open(&self, index: u16, owner: TAddress, key: &RecordDecryptionKey) -> Result<u64> {
        let output = self.output(index)?;
        let (kem, body) = output.split_at(ENCAPSULATION);
        let (nonce, sealed) = body.split_at(NONCE);
        let kem = Ciphertext::try_from(kem)?;
        let aad = Self::associated_data(&self.0[..HEADER], index, &key.destination(owner)?, &kem)?;
        let mut secret = key.0.decapsulate(&kem);
        let cipher = Aes256Gcm::new(&secret);
        secret.as_mut_slice().zeroize();
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(nonce.try_into()?, Payload { msg: sealed, aad: &aad })
                .map_err(|_| anyhow!("Private output authentication failed"))?,
        );
        let (identity, amount) = plaintext.split_at(TAddress::SIZE_IN_BYTES);
        ensure!(identity == owner.as_bytes(), "Private output owner mismatch");
        Ok(u64::from_le_bytes(amount.try_into()?))
    }

    /// Builds the owner action for spending one output. Inclusion and double-spend checks belong to the ledger.
    pub fn spend_intent(&self, index: u16, destination: TAddress) -> Result<Vec<u8>> {
        self.output(index)?;
        let mut intent = b"aleo/pq/record-spend/v1".to_vec();
        intent.extend_from_slice(&self.delivery_id());
        index.write_le(&mut intent)?;
        destination.write_le(&mut intent)?;
        Ok(intent)
    }
}

/// Private witness for an encrypted credits output. The owner and both account keys are committed together.
pub struct NoteOpening<N: Network> {
    pub owner: Address<N>,
    pub keys: [Field<N>; 5],
    pub amount: u64,
    pub blind: Field<N>,
}

impl<N: Network> NoteOpening<N> {
    pub const MASK_DOMAIN: &'static str = "aleo/pq/mask/v1";
    pub const NOTE_DOMAIN: &'static str = "aleo/pq/note/v1";

    pub fn commitment(&self) -> Result<Field<N>> {
        let [a, b, c, d, e] = self.keys;
        N::hash_psd8(&[
            Field::new_domain_separator(Self::NOTE_DOMAIN),
            self.owner.to_field()?,
            a,
            b,
            c,
            d,
            e,
            Field::from_u64(self.amount),
            self.blind,
        ])
    }

    fn mask(&self, context: Field<N>) -> Result<Field<N>> {
        N::hash_psd4(&[Field::new_domain_separator(Self::MASK_DOMAIN), self.blind, context])
    }
}

/// A single on-chain ML-KEM ciphertext, value commitment and masked amount.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountNote<N: Network> {
    pub kem: Box<[u8; ENCAPSULATION]>,
    pub commitment: Field<N>,
    pub encrypted: Field<N>,
}

impl<N: Network> AccountNote<N> {
    pub const SIZE_IN_BYTES: usize = ENCAPSULATION + 2 * Field::<N>::SIZE_IN_BYTES;

    pub fn context(&self) -> Result<Field<N>> {
        N::hash_bhp1024(&self.kem.as_slice().to_bits_le())
    }

    fn opening(
        genesis: N::BlockHash,
        owner: Address<N>,
        destination: &ZAddress,
        secret: &mut SharedKey,
    ) -> Result<NoteOpening<N>> {
        let mut material = Blake2b512::new()
            .chain_update(b"aleo/pq/opening/v1")
            .chain_update(N::ID.to_le_bytes())
            .chain_update(genesis.to_bytes_le()?)
            .chain_update(owner.to_bytes_le()?)
            .chain_update(destination.to_bytes_le()?)
            .chain_update(secret.as_slice())
            .finalize();
        secret.as_mut_slice().zeroize();
        let blind = Field::new(N::Field::from_bytes_le_mod_order(&material));
        material.as_mut_slice().zeroize();
        let keys = ZAddress::account_fields::<N>(destination.signing_identity(), destination.sharing_digest())?;
        Ok(NoteOpening { owner, keys, amount: 0, blind })
    }

    /// Encapsulates one program record. The private opening is never serialized with the execution.
    pub fn encapsulate_record<R: Rng + CryptoRng>(
        genesis: N::BlockHash,
        owner: Address<N>,
        destination: &ZAddress,
        rng: &mut R,
    ) -> Result<(Box<[u8; ENCAPSULATION]>, Field<N>)> {
        let key =
            EncapsulationKey::new(destination.encryption_key().into()).map_err(|_| anyhow!("Invalid ML-KEM key"))?;
        let (kem, mut secret) = key.encapsulate_with_rng(rng);
        let blind = Self::opening(genesis, owner, destination, &mut secret)?.blind;
        Ok((Box::new(kem.into()), blind))
    }

    pub fn decapsulate_record(
        genesis: N::BlockHash,
        owner: Address<N>,
        destination: &ZAddress,
        key: &RecordDecryptionKey,
        kem: &[u8; ENCAPSULATION],
    ) -> Result<Field<N>> {
        ensure!(&key.destination(destination.signing_identity())? == destination, "Wrong record viewing key");
        let mut secret = key.0.decapsulate(&Ciphertext::try_from(kem.as_slice())?);
        Ok(Self::opening(genesis, owner, destination, &mut secret)?.blind)
    }

    /// Creates a witness and encrypted output for a verified recipient.
    pub fn seal<R: Rng + CryptoRng>(
        genesis: N::BlockHash,
        owner: Address<N>,
        destination: &ZAddress,
        amount: u64,
        rng: &mut R,
    ) -> Result<(Self, NoteOpening<N>)> {
        ensure!(amount > 0, "Empty account note");
        let key =
            EncapsulationKey::new(destination.encryption_key().into()).map_err(|_| anyhow!("Invalid ML-KEM key"))?;
        let (kem, mut secret) = key.encapsulate_with_rng(rng);
        let mut opening = Self::opening(genesis, owner, destination, &mut secret)?;
        opening.amount = amount;
        let mut note = Self { kem: Box::new(kem.into()), commitment: opening.commitment()?, encrypted: Field::zero() };
        note.encrypted = Field::from_u64(amount) + opening.mask(note.context()?)?;
        Ok((note, opening))
    }

    /// Checks the complete opening before returning an amount or spend witness.
    pub fn open(
        &self,
        genesis: N::BlockHash,
        owner: Address<N>,
        destination: &ZAddress,
        key: &RecordDecryptionKey,
    ) -> Result<NoteOpening<N>> {
        ensure!(&key.destination(destination.signing_identity())? == destination, "Wrong viewing key");
        let mut secret = key.0.decapsulate(&Ciphertext::try_from(self.kem.as_slice())?);
        let mut opening = Self::opening(genesis, owner, destination, &mut secret)?;
        let value = self.encrypted - opening.mask(self.context()?)?;
        opening.amount = u64::read_le(value.to_bytes_le()?.as_slice())?;
        ensure!(
            opening.amount > 0 && Field::from_u64(opening.amount) == value && opening.commitment()? == self.commitment,
            "Invalid account note"
        );
        Ok(opening)
    }
}

impl<N: Network> ToBytes for AccountNote<N> {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        writer.write_all(self.kem.as_slice())?;
        self.commitment.write_le(&mut writer)?;
        self.encrypted.write_le(writer)
    }
}

impl<N: Network> FromBytes for AccountNote<N> {
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        Ok(Self {
            kem: Box::new(<[u8; ENCAPSULATION]>::read_le(&mut reader)?),
            commitment: Field::read_le(&mut reader)?,
            encrypted: Field::read_le(reader)?,
        })
    }

    fn from_bytes_le(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() == Self::SIZE_IN_BYTES, "Invalid account note size");
        Ok(Self::read_le(bytes)?)
    }

    fn from_bytes_le_unchecked(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes_le(bytes)
    }
}

/// A single high-entropy wallet backup derives independent signing and viewing secrets.
pub struct AccountKeys {
    pub signing: crate::MlDsa65SigningKey,
    pub viewing: RecordDecryptionKey,
}

impl AccountKeys {
    /// Samples a wallet and its recoverable backup. Wallets must supply an OS-backed cryptographic RNG.
    pub fn generate<R: CryptoRng + Rng>(rng: &mut R) -> (Self, Zeroizing<[u8; 64]>) {
        let mut seed = Zeroizing::new([0; 64]);
        rng.fill_bytes(seed.as_mut());
        (Self::from_seed(&seed), seed)
    }

    /// The input must be a uniformly random wallet secret. It is never a password or public key.
    pub fn from_seed(seed: &[u8; 64]) -> Self {
        let derive = |domain: &[u8]| -> Zeroizing<[u8; 64]> {
            let mut digest = Blake2b512::new().chain_update(domain).chain_update(seed).finalize();
            let bytes = Zeroizing::new(digest.as_slice().try_into().expect("BLAKE2b-512 always returns 64 bytes"));
            digest.as_mut_slice().zeroize();
            bytes
        };
        let signing = derive(b"aleo/pq/wallet/ml-dsa-65/v1");
        let viewing = derive(b"aleo/pq/wallet/ml-kem-768/v1");
        Self {
            signing: crate::MlDsa65SigningKey::from_seed(signing.first_chunk::<32>().expect("The digest has 64 bytes")),
            viewing: RecordDecryptionKey::from_seed(&viewing),
        }
    }

    pub fn destination(&self) -> Result<ZAddress> {
        self.viewing.destination(TAddress::from_ml_dsa_65_public_key(&self.signing.public_key())?)
    }

    /// Checks a backup against a derived address or an original owner and a trusted frozen root.
    pub fn restore<N: Network>(
        genesis: N::BlockHash,
        owner: Address<N>,
        seed: &[u8; 64],
        migration: Option<(Field<N>, &snarkvm_console_network::MerklePath<N, 32>)>,
    ) -> Result<Self> {
        let wallet = Self::from_seed(seed);
        let destination = wallet.destination()?;
        if let Some((root, path)) = migration {
            destination.verify_migration::<N>(genesis, owner, root, path)?;
        } else {
            ensure!(destination.derived_address::<N>()? == owner, "Backup does not match account");
        }
        Ok(wallet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MlDsa65SigningKey, TestRng};

    #[test]
    fn private_output_authenticates_header_slot_and_ciphertext() -> Result<()> {
        let rng = &mut TestRng::fixed(876);
        let signer = MlDsa65SigningKey::from_seed(&[9; 32]);
        let owner = TAddress::from_ml_dsa_65_public_key(&signer.public_key())?;
        let key = RecordDecryptionKey::generate(rng);
        let address = key.destination(owner)?;
        let mut payment = PrivatePayment::seal([5; 32], &[(&address, 7), (&address, 9)], rng)?;
        for offset in [0, 32, HEADER, HEADER + ENCAPSULATION, HEADER + ENCAPSULATION + NONCE, HEADER + OUTPUT - 1] {
            payment.0[offset] ^= 1;
            assert!(payment.open(0, owner, &key).is_err());
            payment.0[offset] ^= 1;
        }
        payment.0[HEADER..].rotate_left(OUTPUT);
        assert!(payment.open(0, owner, &key).is_err());
        assert!(payment.open(1, owner, &key).is_err());
        Ok(())
    }
}
