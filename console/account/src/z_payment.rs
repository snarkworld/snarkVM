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

//! Wallet-side encrypted credits outputs and spend authorizations.
//! Ledger inclusion, uniqueness and proof of value conservation require a shielded pool.

use aes_gcm::{
    Aes256Gcm,
    KeyInit,
    aead::{Aead, Payload},
};
use blake2::{Blake2b512, Digest};
use ml_kem::{Decapsulate, Encapsulate, SharedKey, ml_kem_768::Ciphertext};
use snarkvm_console_network::prelude::*;
use snarkvm_console_types::U64;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    CryptoRng,
    Field,
    MlDsa65SigningKey,
    P521SigningKey,
    Result,
    Rng,
    ToBytes,
    ZAddress,
    ZViewKey,
    anyhow,
    ensure,
    p521_builtin_public_key,
    t_address::{
        sign_ml_dsa_65_with_context,
        sign_p521_with_domain,
        verify_ml_dsa_65_signature,
        verify_p521_signature,
    },
};

const VERSION: u8 = 0;
const HEADER: usize = 1 + 2 + 32;
const ENCAPSULATION: usize = 1088;
const NONCE: usize = 12;
const OUTPUT: usize = ENCAPSULATION + NONCE + 8 + 16;
const SPEND_DOMAIN: &[u8; 16] = b"Aleo_Sig_Request";

/// A wallet delivery. Only the recipient's encrypted amount is carried in each output.
pub struct ZPayment<N: Network> {
    genesis: N::BlockHash,
    bytes: Vec<u8>,
    id: [u8; 64],
}

impl<N: Network> ZPayment<N> {
    /// Encrypts one or more outputs to authenticated, self-contained destinations.
    /// This creates ciphertexts only and gives them no ledger value.
    pub fn seal<R: Rng + CryptoRng>(genesis: N::BlockHash, outputs: &[(&ZAddress, u64)], rng: &mut R) -> Result<Self> {
        let count = u16::try_from(outputs.len())?;
        ensure!(count > 0 && outputs.iter().all(|(_, amount)| *amount > 0), "Expected nonempty positive Z outputs");
        let mut bytes = Vec::with_capacity(HEADER + outputs.len() * OUTPUT);
        bytes.push(VERSION);
        count.write_le(&mut bytes)?;
        bytes.resize(HEADER, 0);
        rng.fill_bytes(&mut bytes[3..]);
        for (index, (address, amount)) in (0..count).zip(outputs) {
            let (kem, mut secret) = address.encapsulation_key()?.encapsulate_with_rng(rng);
            let cipher = Self::cipher(&mut secret);
            let mut nonce = [0; NONCE];
            rng.fill_bytes(&mut nonce);
            let aad = Self::aad(genesis, &bytes[..HEADER], index, address, &kem)?;
            let plaintext = Zeroizing::new(amount.to_le_bytes());
            let sealed = cipher
                .encrypt((&nonce).into(), Payload { msg: plaintext.as_ref(), aad: &aad })
                .map_err(|_| anyhow!("Z output encryption failed"))?;
            bytes.extend_from_slice(&kem);
            bytes.extend_from_slice(&nonce);
            bytes.extend_from_slice(&sealed);
        }
        Ok(Self { genesis, id: Self::delivery_id(genesis, &bytes)?, bytes })
    }

    // Each encapsulation supplies a fresh 256-bit key for one AEAD invocation.
    fn cipher(secret: &mut SharedKey) -> Aes256Gcm {
        let cipher = Aes256Gcm::new(secret);
        secret.as_mut_slice().zeroize();
        cipher
    }

    fn aad(genesis: N::BlockHash, header: &[u8], index: u16, address: &ZAddress, kem: &[u8]) -> Result<Vec<u8>> {
        let mut aad = Vec::with_capacity(64 + HEADER + ZAddress::SIZE_IN_BYTES + ENCAPSULATION);
        aad.extend_from_slice(b"aleo/z/output/v0");
        N::ID.write_le(&mut aad)?;
        genesis.write_le(&mut aad)?;
        aad.extend_from_slice(header);
        index.write_le(&mut aad)?;
        address.write_le(&mut aad)?;
        aad.extend_from_slice(kem);
        Ok(aad)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn output_count(&self) -> u16 {
        u16::from_le_bytes([self.bytes[1], self.bytes[2]])
    }

    /// Binds the delivery to the network, genesis and every byte of every output.
    pub const fn id(&self) -> [u8; 64] {
        self.id
    }

    fn delivery_id(genesis: N::BlockHash, bytes: &[u8]) -> Result<[u8; 64]> {
        Ok(Blake2b512::new()
            .chain_update(b"aleo/z/payment/v0")
            .chain_update(N::ID.to_le_bytes())
            .chain_update(genesis.to_bytes_le()?)
            .chain_update(bytes)
            .finalize()
            .into())
    }

    /// Checks the complete envelope against an independently authenticated delivery ID.
    pub fn decode(genesis: N::BlockHash, bytes: &[u8], expected_id: &[u8; 64]) -> Result<Self> {
        ensure!(bytes.len() >= HEADER && bytes[0] == VERSION, "Invalid Z payment header");
        let count = u16::from_le_bytes([bytes[1], bytes[2]]);
        ensure!(count > 0 && bytes.len() == HEADER + usize::from(count) * OUTPUT, "Invalid Z payment size");
        let id = Self::delivery_id(genesis, bytes)?;
        ensure!(id == *expected_id, "Unexpected Z payment");
        Ok(Self { genesis, id, bytes: bytes.to_vec() })
    }

    /// Authenticates the recipient, chain and output position before releasing the amount.
    pub fn open<'a>(&'a self, index: u16, owner: &'a ZAddress, view: &ZViewKey) -> Result<ZNote<'a, N>> {
        ensure!(owner.view_public_key() == &view.public_key(), "Mismatched Z view key");
        ensure!(view.serial_commitment()? == owner.serial_commitment(), "Incorrect serial key");
        let start = HEADER + usize::from(index) * OUTPUT;
        let output = self.bytes.get(start..start + OUTPUT).ok_or_else(|| anyhow!("Missing Z output"))?;
        let (kem, body) = output.split_at(ENCAPSULATION);
        let (nonce, sealed) = body.split_at(NONCE);
        let aad = Self::aad(self.genesis, &self.bytes[..HEADER], index, owner, kem)?;
        let mut secret = view.0.decapsulate(&Ciphertext::try_from(kem)?);
        let cipher = Self::cipher(&mut secret);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(nonce.try_into()?, Payload { msg: sealed, aad: &aad })
                .map_err(|_| anyhow!("Z output authentication failed"))?,
        );
        let amount = u64::from_le_bytes(plaintext.as_slice().try_into()?);
        ensure!(amount > 0, "Invalid Z output amount");
        Ok(ZNote { payment: self, index, owner, amount })
    }
}

/// The separate spending credential used by the owner of a private output.
#[derive(Clone, Copy)]
pub enum ZSigningKey<'a> {
    P521(&'a P521SigningKey),
    MlDsa65(&'a MlDsa65SigningKey),
}

impl ZSigningKey<'_> {
    /// Derives a private destination from independent spend and view keys.
    pub fn address(&self, view: &ZViewKey) -> Result<ZAddress> {
        match self {
            Self::P521(key) => ZAddress::from_p521_public_key(
                &p521_builtin_public_key(key),
                &view.public_key(),
                view.serial_commitment()?,
            ),
            Self::MlDsa65(key) => {
                ZAddress::from_ml_dsa_65_public_key(&key.public_key(), &view.public_key(), view.serial_commitment()?)
            }
        }
    }
}

/// Private wallet witness. Keep this separate from the delivery to avoid identifying the sender.
pub enum ZAuthorization {
    P521 { public_key: [u8; 67], signature: [u8; 132] },
    MlDsa65 { public_key: Box<[u8; 1952]>, signature: Box<[u8; 3309]> },
}

/// An authenticated wallet opening, with no claim about ledger inclusion or spent status.
pub struct ZNote<'a, N: Network> {
    payment: &'a ZPayment<N>,
    index: u16,
    owner: &'a ZAddress,
    amount: u64,
}

impl<N: Network> ZNote<'_, N> {
    /// Returns the decrypted amount in microcredits.
    pub const fn amount(&self) -> u64 {
        self.amount
    }

    fn intent(&self, outputs: &ZPayment<N>) -> Result<Vec<u8>> {
        ensure!(self.payment.genesis == outputs.genesis, "Unexpected Z payment chain");
        let mut intent = Vec::with_capacity(65 + 64 + 2 + 64);
        intent.extend_from_slice(self.owner.identity().as_bytes());
        intent.extend_from_slice(&self.payment.id());
        self.index.write_le(&mut intent)?;
        intent.extend_from_slice(&outputs.id());
        Ok(intent)
    }

    /// Builds a wallet spend with exact change to this destination and a detached authorization.
    pub fn spend<R: Rng + CryptoRng>(
        &self,
        recipient: &ZAddress,
        amount: u64,
        key: ZSigningKey<'_>,
        rng: &mut R,
    ) -> Result<(ZPayment<N>, ZAuthorization)> {
        ensure!(amount > 0 && amount <= self.amount, "Invalid Z spend amount");
        let outputs = [(recipient, amount), (self.owner, self.amount - amount)];
        let count = if amount == self.amount { 1 } else { 2 };
        let payment = ZPayment::seal(self.payment.genesis, &outputs[..count], rng)?;
        let intent = self.intent(&payment)?;
        let authorization = match key {
            ZSigningKey::P521(key) => {
                let public_key = p521_builtin_public_key(key);
                self.owner.check_p521(&public_key)?;
                ZAuthorization::P521 { public_key, signature: sign_p521_with_domain(key, &intent, SPEND_DOMAIN)? }
            }
            ZSigningKey::MlDsa65(key) => {
                let public_key = key.public_key();
                self.owner.check_ml_dsa_65(&public_key)?;
                ZAuthorization::MlDsa65 {
                    public_key: Box::new(public_key),
                    signature: Box::new(sign_ml_dsa_65_with_context(key, &intent, SPEND_DOMAIN)?),
                }
            }
        };
        Ok((payment, authorization))
    }

    /// Checks only the owner's authorization of this input slot and the exact encrypted outputs.
    pub fn verify_spend(&self, outputs: &ZPayment<N>, authorization: &ZAuthorization) -> Result<()> {
        let intent = self.intent(outputs)?;
        match authorization {
            ZAuthorization::P521 { public_key, signature } => {
                self.owner.check_p521(public_key)?;
                verify_p521_signature(public_key, &intent, SPEND_DOMAIN, signature)
            }
            ZAuthorization::MlDsa65 { public_key, signature } => {
                self.owner.check_ml_dsa_65(public_key)?;
                verify_ml_dsa_65_signature(public_key.as_slice(), &intent, SPEND_DOMAIN, signature.as_slice())
            }
        }
    }
}

/// A private credits opening. Keep the blinding field with the wallet's secret material.
pub struct ZOpening<N: Network> {
    pub owner: Field<N>,
    pub amount: u64,
    pub blind: Field<N>,
    pub ek: Box<[u8; 1184]>,
    pub binding: crate::KemBinding,
    serial_key: Option<Zeroizing<[u8; 64]>>,
}

impl<N: Network> ZOpening<N> {
    pub const MASK_DOMAIN: &'static str = "aleo/z/mask/v1";
    pub const NOTE_DOMAIN: &'static str = "aleo/z/note/v1";
    pub const SERIAL_DOMAIN: &'static str = "aleo/z/nullifier/v1";

    pub fn commitment(&self) -> Result<Field<N>> {
        N::hash_psd4(&[
            Field::new_domain_separator(Self::NOTE_DOMAIN),
            self.owner,
            Field::from_u64(self.amount),
            self.blind,
        ])
    }

    /// Private witness available only after the recipient opens a note.
    pub fn serial_key(&self) -> Result<&[u8; 64]> {
        self.serial_key.as_deref().ok_or_else(|| anyhow!("Missing serial-number secret"))
    }

    pub fn nullifier(&self) -> Result<Field<N>> {
        let mut inputs = vec![Field::new_domain_separator(Self::SERIAL_DOMAIN), self.commitment()?];
        for limb in self.serial_key()?.chunks_exact(16) {
            inputs.push(Field::from_u128(u128::from_le_bytes(limb.try_into()?)));
        }
        N::hash_psd4(&inputs)
    }

    fn pad(blind: Field<N>, context: Field<N>) -> Result<Field<N>> {
        N::hash_psd4(&[Field::new_domain_separator(Self::MASK_DOMAIN), blind, context])
    }
}

/// An on-chain delivery. The Varuna statement binds the encrypted amount to the note commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZRecord<N: Network> {
    pub kem: Box<[u8; ENCAPSULATION]>,
    pub commitment: Field<N>,
    pub encrypted: Field<N>,
}

impl<N: Network> ZRecord<N> {
    pub const SIZE_IN_BYTES: usize = ENCAPSULATION + 2 * Field::<N>::SIZE_IN_BYTES;

    fn derive(genesis: N::BlockHash, address: &ZAddress, secret: &mut SharedKey) -> Result<Field<N>> {
        let mut material = Blake2b512::new()
            .chain_update(b"aleo/z/opening/v1")
            .chain_update(N::ID.to_le_bytes())
            .chain_update(genesis.to_bytes_le()?)
            .chain_update(address.to_bytes_le()?)
            .chain_update(secret.as_slice())
            .finalize();
        secret.as_mut_slice().zeroize();
        let result = Field::new(N::Field::from_bytes_le_mod_order(&material));
        material.as_mut_slice().zeroize();
        Ok(result)
    }

    /// Public encryption context, including the full encapsulation.
    pub fn context(&self) -> Result<Field<N>> {
        N::hash_bhp1024(&self.kem.as_slice().to_bits_le())
    }

    pub fn seal<R: Rng + CryptoRng>(
        genesis: N::BlockHash,
        address: &ZAddress,
        amount: u64,
        rng: &mut R,
    ) -> Result<(Self, ZOpening<N>)> {
        ensure!(amount > 0, "Empty Z record");
        let (kem, mut secret) = address.encapsulation_key()?.encapsulate_with_rng(rng);
        let blind = Self::derive(genesis, address, &mut secret)?;
        let opening = ZOpening {
            owner: address.owner()?,
            amount,
            blind,
            ek: Box::new(*address.view_public_key()),
            binding: address.kem_binding(),
            serial_key: None,
        };
        let mut record =
            Self { kem: Box::new(kem.into()), commitment: opening.commitment()?, encrypted: Field::zero() };
        record.encrypted = Field::from_u64(amount) + ZOpening::pad(blind, record.context()?)?;
        Ok((record, opening))
    }

    /// Authenticates the recovered opening against the exact on-chain commitment.
    pub fn open(&self, genesis: N::BlockHash, address: &ZAddress, view: &ZViewKey) -> Result<ZOpening<N>> {
        ensure!(address.view_public_key() == &view.public_key(), "Unexpected Z view key");
        let mut secret = view.0.decapsulate(&Ciphertext::try_from(self.kem.as_slice())?);
        let blind = Self::derive(genesis, address, &mut secret)?;
        let amount = *U64::from_field(&(self.encrypted - ZOpening::pad(blind, self.context()?)?))?;
        let opening = ZOpening {
            owner: address.owner()?,
            amount,
            blind,
            ek: Box::new(*address.view_public_key()),
            binding: address.kem_binding(),
            serial_key: Some(view.serial_key()?),
        };
        ensure!(view.serial_commitment()? == address.serial_commitment(), "Incorrect serial key");
        ensure!(amount > 0 && opening.commitment()? == self.commitment, "Invalid Z opening");
        Ok(opening)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TestRng;
    use snarkvm_console_network::TestnetV0;

    #[test]
    fn output_authentication_is_independent_of_delivery_hash() -> Result<()> {
        let rng = &mut TestRng::fixed(700);
        let view = ZViewKey::generate(rng);
        let owner = ZAddress::from_ml_dsa_65_public_key(
            &MlDsa65SigningKey::from_seed(&[7; 32]).public_key(),
            &view.public_key(),
            view.serial_commitment()?,
        )?;
        let mut payment = ZPayment::<TestnetV0>::seal(Default::default(), &[(&owner, 5), (&owner, 6)], rng)?;
        for offset in [0, 1, 3, HEADER, HEADER + ENCAPSULATION, HEADER + ENCAPSULATION + NONCE, HEADER + OUTPUT - 1] {
            payment.bytes[offset] ^= 1;
            assert!(payment.open(0, &owner, &view).is_err());
            payment.bytes[offset] ^= 1;
        }
        payment.bytes[HEADER..].rotate_left(OUTPUT);
        assert!(payment.open(0, &owner, &view).is_err());
        assert!(payment.open(1, &owner, &view).is_err());
        Ok(())
    }
}
