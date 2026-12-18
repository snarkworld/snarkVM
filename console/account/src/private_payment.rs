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
    ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey},
};
use zeroize::{Zeroize, Zeroizing};

use crate::{CryptoRng, Result, Rng, TAddress, ToBytes, ZAddress, anyhow, ensure};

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
