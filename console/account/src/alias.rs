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

use std::collections::HashMap;

use snarkvm_console_network::{MerklePath, PoseidonMerkleTree, prelude::*};

use crate::{
    Address,
    ComputeKey,
    Field,
    MlDsa65SigningKey,
    PrivateKey,
    Signature,
    TAddress,
    t_address::sign_ml_dsa_65_with_context,
};

const ALIAS_DEPTH: u8 = 32;
const REGISTER: &[u8] = b"aleo/pq/alias/register/v1";
const AUTHORIZE: &[u8] = b"aleo/pq/alias/authorize/v1";

/// Proof of possession of both the legacy compute key's secret and the replacement ML-DSA key.
#[derive(Clone)]
pub struct AliasRegistration<N: Network> {
    pub legacy_signature: Signature<N>,
    pub public_key: Box<[u8; 1952]>,
    pub signature: Box<[u8; 3309]>,
}

impl<N: Network> AliasRegistration<N> {
    fn message(genesis: N::BlockHash, old: ComputeKey<N>, new: &[u8; 1952]) -> Result<Vec<u8>> {
        let mut body = REGISTER.to_vec();
        N::ID.write_le(&mut body)?;
        genesis.write_le(&mut body)?;
        old.to_address().write_le(&mut body)?;
        old.write_le(&mut body)?;
        body.extend_from_slice(new);
        Ok(body)
    }

    /// Binds both public keys and the derived address to this chain.
    pub fn sign<R: Rng + CryptoRng>(
        genesis: N::BlockHash,
        legacy: &PrivateKey<N>,
        new: &MlDsa65SigningKey,
        rng: &mut R,
    ) -> Result<Self> {
        let public_key = Box::new(new.public_key());
        let body = Self::message(genesis, ComputeKey::try_from(legacy)?, &public_key)?;
        Ok(Self {
            legacy_signature: legacy.sign_bytes(&body, rng)?,
            public_key,
            signature: Box::new(sign_ml_dsa_65_with_context(new, &body, REGISTER)?),
        })
    }
}

/// A replacement signature and its membership witness. The verifier supplies the owner and intent.
#[derive(Clone)]
pub struct AliasAuthorization<N: Network> {
    pub path: MerklePath<N, ALIAS_DEPTH>,
    pub public_key: Box<[u8; 1952]>,
    pub signature: Box<[u8; 3309]>,
}

struct AliasEntry {
    index: usize,
    signer: TAddress,
    nonce: u64,
}

/// In-memory comparison of alias-based authorization with direct account migration.
/// The registry has no authority over consensus or the encryption directory.
pub struct AliasRegistry<N: Network> {
    genesis: N::BlockHash,
    tree: PoseidonMerkleTree<N, ALIAS_DEPTH>,
    entries: HashMap<Address<N>, AliasEntry>,
    closed: bool,
}

impl<N: Network> AliasRegistry<N> {
    pub fn new(genesis: N::BlockHash) -> Result<Self> {
        Ok(Self { genesis, tree: N::merkle_tree_psd(&[])?, entries: HashMap::new(), closed: false })
    }

    /// Irreversibly ends legacy authorization and new registrations in this model.
    pub fn close(&mut self) {
        self.closed = true;
    }

    pub fn allows_legacy(&self, owner: Address<N>) -> bool {
        !self.closed && !self.entries.contains_key(&owner)
    }

    /// Resolves an old identifier against local registry state. The sender still needs a signed encryption key.
    pub fn registered_signer(&self, owner: Address<N>) -> Option<TAddress> {
        self.entries.get(&owner).map(|entry| entry.signer)
    }

    pub fn root(&self) -> Field<N> {
        *self.tree.root()
    }

    /// Canonical membership leaf shared by wallets, the ledger and the alias transaction circuit.
    pub fn leaf(genesis: N::BlockHash, owner: Address<N>, signer: TAddress) -> Result<Vec<Field<N>>> {
        let mut bytes = b"aleo/pq/alias/leaf/v1".to_vec();
        N::ID.write_le(&mut bytes)?;
        genesis.write_le(&mut bytes)?;
        owner.write_le(&mut bytes)?;
        signer.write_le(&mut bytes)?;
        bytes.to_bits_le().chunks(Field::<N>::size_in_data_bits()).map(Field::from_bits_le).collect()
    }

    /// Registers a single, immutable replacement for the signer of the legacy signature.
    pub fn register(&mut self, pair: &AliasRegistration<N>) -> Result<()> {
        let owner = pair.legacy_signature.to_address();
        ensure!(self.allows_legacy(owner), "Registration closed or owner already registered");
        let body =
            AliasRegistration::<N>::message(self.genesis, pair.legacy_signature.compute_key(), &pair.public_key)?;
        ensure!(pair.legacy_signature.verify_bytes(&owner, &body), "Invalid legacy authorization");
        let signer = TAddress::from_ml_dsa_65_public_key(pair.public_key.as_slice())?;
        signer.verify_ml_dsa_65_with_context(pair.public_key.as_slice(), &body, REGISTER, pair.signature.as_slice())?;
        ensure!(self.entries.values().all(|entry| entry.signer != signer), "Signing key already registered");
        let index = self.tree.number_of_leaves();
        self.tree.append(&[Self::leaf(self.genesis, owner, signer)?])?;
        self.entries.insert(owner, AliasEntry { index, signer, nonce: 0 });
        Ok(())
    }

    fn message(&self, owner: Address<N>, nonce: u64, intent: &[u8]) -> Result<Vec<u8>> {
        ensure!(!intent.is_empty(), "Missing alias action");
        let mut body = N::ID.to_bytes_le()?;
        self.genesis.write_le(&mut body)?;
        self.root().write_le(&mut body)?;
        owner.write_le(&mut body)?;
        nonce.write_le(&mut body)?;
        body.extend_from_slice(intent);
        Ok(body)
    }

    /// Signs the application's canonical action at the current registry root and account nonce.
    pub fn prove(&self, owner: Address<N>, key: &MlDsa65SigningKey, intent: &[u8]) -> Result<AliasAuthorization<N>> {
        let entry = self.entries.get(&owner).ok_or_else(|| anyhow!("Unregistered owner"))?;
        let public_key = Box::new(key.public_key());
        ensure!(TAddress::from_ml_dsa_65_public_key(public_key.as_slice())? == entry.signer, "Wrong alias key");
        let message = self.message(owner, entry.nonce, intent)?;
        Ok(AliasAuthorization {
            path: self.tree.prove(entry.index, &Self::leaf(self.genesis, owner, entry.signer)?)?,
            public_key,
            signature: Box::new(sign_ml_dsa_65_with_context(key, &message, AUTHORIZE)?),
        })
    }

    /// Verifies membership at the accepted root and consumes the owner's next nonce on success.
    pub fn authorize(&mut self, owner: Address<N>, intent: &[u8], proof: &AliasAuthorization<N>) -> Result<()> {
        let signer = TAddress::from_ml_dsa_65_public_key(proof.public_key.as_slice())?;
        let leaf = Self::leaf(self.genesis, owner, signer)?;
        ensure!(N::verify_merkle_path_psd(&proof.path, &self.root(), &leaf), "Invalid alias membership");
        let entry = self.entries.get(&owner).ok_or_else(|| anyhow!("Unregistered owner"))?;
        let body = self.message(owner, entry.nonce, intent)?;
        entry.signer.verify_ml_dsa_65_with_context(
            proof.public_key.as_slice(),
            &body,
            AUTHORIZE,
            proof.signature.as_slice(),
        )?;
        let entry = self.entries.get_mut(&owner).ok_or_else(|| anyhow!("Unregistered owner"))?;
        entry.nonce = entry.nonce.checked_add(1).ok_or_else(|| anyhow!("Alias nonce exhausted"))?;
        Ok(())
    }
}
