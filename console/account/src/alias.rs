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
    ZAddress,
    t_address::sign_ml_dsa_65_with_context,
};

const ALIAS_DEPTH: u8 = 32;
const REGISTER: &[u8] = b"aleo/pq/alias/register/v1";
const AUTHORIZE: &[u8] = b"aleo/pq/alias/authorize/v1";

/// A full-width, depth-32 proof over the address-sorted migration entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrationProof {
    pub index: u32,
    pub siblings: [[u8; 64]; 32],
}

impl MigrationProof {
    fn hash(domain: &[u8], level: u8, left: &[u8], right: &[u8]) -> [u8; 64] {
        use blake2::{Blake2b512, Digest};
        Blake2b512::new()
            .chain_update(domain)
            .chain_update([level])
            .chain_update(left)
            .chain_update(right)
            .finalize()
            .into()
    }

    fn leaf<N: Network>(entry: &[Field<N>]) -> Result<[u8; 64]> {
        ensure!(entry.len() == 7, "Incorrect migration leaf width");
        let mut bytes = N::ID.to_bytes_le()?;
        for field in entry {
            field.write_le(&mut bytes)?;
        }
        Ok(Self::hash(b"aleo/pq/registry/leaf/v1", 0, &bytes, &[]))
    }

    fn node(level: u8, left: &[u8; 64], right: &[u8; 64]) -> [u8; 64] {
        Self::hash(b"aleo/pq/registry/node/v1", level, left, right)
    }

    /// Three little-endian fields store the complete digest without reduction.
    fn fields<N: Network>(digest: &[u8; 64]) -> Result<[Field<N>; 3]> {
        Ok([
            Field::from_bits_le(&(&digest[..22]).to_bits_le())?,
            Field::from_bits_le(&(&digest[22..44]).to_bits_le())?,
            Field::from_bits_le(&(&digest[44..]).to_bits_le())?,
        ])
    }

    pub fn build<N: Network>(leaves: &[Vec<Field<N>>], target: Option<usize>) -> Result<([Field<N>; 3], Option<Self>)> {
        ensure!(
            leaves.len() as u64 <= 1u64 << 32 && target.is_none_or(|i| i < leaves.len()),
            "Invalid registry size or index"
        );
        let mut row = leaves.iter().map(|entry| Self::leaf::<N>(entry)).collect::<Result<Vec<_>>>()?;
        let mut empty = Self::hash(b"aleo/pq/registry/empty/v1", 0, &[], &[]);
        let mut index = target.unwrap_or_default();
        let mut proof = Self { index: u32::try_from(index)?, siblings: [[0; 64]; 32] };
        for level in 0..32u8 {
            proof.siblings[usize::from(level)] = row.get(index ^ 1).copied().unwrap_or(empty);
            index >>= 1;
            row = row.chunks(2).map(|pair| Self::node(level, &pair[0], pair.get(1).unwrap_or(&empty))).collect();
            empty = Self::node(level, &empty, &empty);
        }
        Ok((Self::fields(row.first().unwrap_or(&empty))?, target.map(|_| proof)))
    }

    /// Wallets supply the root fields from a trusted chain independently of the directory response.
    pub fn verify<N: Network>(
        &self,
        genesis: N::BlockHash,
        owner: Address<N>,
        destination: &ZAddress,
        trusted: &[Field<N>; 3],
    ) -> Result<()> {
        let leaf = AliasRegistry::<N>::migration_leaf(
            genesis,
            owner,
            destination.signing_identity(),
            destination.sharing_digest(),
        )?;
        let mut digest = Self::leaf::<N>(&leaf)?;
        for level in 0..32u8 {
            let sibling = &self.siblings[usize::from(level)];
            digest = if (self.index >> level) & 1 == 0 {
                Self::node(level, &digest, sibling)
            } else {
                Self::node(level, sibling, &digest)
            };
        }
        ensure!(&Self::fields::<N>(&digest)? == trusted, "Invalid migration digest path");
        Ok(())
    }
}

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
    pub const MIGRATION_DOMAIN: &'static str = "aleo/pq/migrate/leaf/v2";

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
        // Signing-only entries reserve the domain and owner slots in the shared registry.
        let mut fields = Vec::with_capacity(7);
        fields.extend([Field::zero(); 2]);
        for chunk in bytes.to_bits_le().chunks(Field::<N>::size_in_data_bits()) {
            fields.push(Field::from_bits_le(chunk)?);
        }
        Ok(fields)
    }

    /// Only the frozen registration binds the key pair to this chain.
    /// The remaining fields are the owner followed by both complete key digests.
    pub fn migration_leaf(
        genesis: N::BlockHash,
        owner: Address<N>,
        signer: TAddress,
        sharing: [u8; 64],
    ) -> Result<Vec<Field<N>>> {
        let domain =
            N::hash_psd4(&[Field::new_domain_separator(Self::MIGRATION_DOMAIN), Field::from_u16(N::ID), *genesis])?;
        let mut leaf = Vec::with_capacity(7);
        leaf.extend([domain, owner.to_field()?]);
        leaf.extend(ZAddress::account_fields::<N>(signer, sharing)?);
        Ok(leaf)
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
