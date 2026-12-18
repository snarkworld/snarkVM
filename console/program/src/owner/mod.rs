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

mod bytes;
mod serialize;
mod string;

use crate::ProgramID;
use snarkvm_console_account::{Address, MlDsa65SigningKey, PrivateKey, Signature, TAddress};
use snarkvm_console_network::Network;
use snarkvm_console_types::prelude::*;

/// A program-specific certificate links an owner identifier to the ML-DSA key.
/// The deployment ID commits to the signing identity in every paired edition.
#[derive(Clone, PartialEq, Eq, Hash)]
struct ProgramAlias<N: Network> {
    genesis: N::BlockHash,
    program: ProgramID<N>,
    public_key: [u8; 1952],
    authorization: [u8; 3309],
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ProgramOwner<N: Network> {
    /// The address of the program owner.
    address: Address<N>,
    /// The legacy signature covers either the deployment ID or a program-specific key assignment.
    signature: Signature<N>,
    alias: Option<Box<ProgramAlias<N>>>,
}

impl<N: Network> ProgramOwner<N> {
    /// Initializes a new program owner.
    pub fn new<R: Rng + CryptoRng>(private_key: &PrivateKey<N>, deployment_id: Field<N>, rng: &mut R) -> Result<Self> {
        // Derive the address.
        let address = Address::try_from(private_key)?;
        // Sign the transaction ID.
        let signature = private_key.sign(&[deployment_id], rng)?;
        // Return the program owner.
        Ok(Self { address, signature, alias: None })
    }

    /// Initializes a new program owner from an address and signature.
    pub fn from(address: Address<N>, signature: Signature<N>) -> Self {
        Self { address, signature, alias: None }
    }

    /// Returns the address of the program owner.
    pub const fn address(&self) -> Address<N> {
        self.address
    }

    /// Returns the signature of the program owner.
    pub const fn signature(&self) -> &Signature<N> {
        &self.signature
    }

    /// Registers the replacement key for one program. Both keys authorize the first paired edition.
    pub fn pair<R: Rng + CryptoRng>(
        legacy: &PrivateKey<N>,
        key: &MlDsa65SigningKey,
        genesis: N::BlockHash,
        program: ProgramID<N>,
        deployment_id: Field<N>,
        rng: &mut R,
    ) -> Result<Self> {
        ensure!(N::CREDITS_T_ACTIVATION_HEIGHT.is_some(), "Program aliases are disabled");
        let address = Address::try_from(legacy)?;
        let public_key = key.public_key();
        let signer = TAddress::from_ml_dsa_65_public_key(&public_key)?;
        let mut intent = Self::assignment(genesis, program, address, signer)?;
        let signature = legacy.sign_bytes(&intent, rng)?;
        deployment_id.write_le(&mut intent)?;
        let authorization = key.sign_owner_action::<N>(genesis, &intent)?;
        Ok(Self {
            address,
            signature,
            alias: Some(Box::new(ProgramAlias { genesis, program, public_key, authorization })),
        })
    }

    fn assignment(
        genesis: N::BlockHash,
        program: ProgramID<N>,
        address: Address<N>,
        signer: TAddress,
    ) -> Result<Vec<u8>> {
        let mut bytes = b"aleo/pq/program/assign/v1".to_vec();
        N::ID.write_le(&mut bytes)?;
        genesis.write_le(&mut bytes)?;
        program.write_le(&mut bytes)?;
        address.write_le(&mut bytes)?;
        signer.write_le(&mut bytes)?;
        Ok(bytes)
    }

    /// Signs a later edition with the registered key and the original public assignment.
    pub fn authorize_upgrade(&self, key: &MlDsa65SigningKey, deployment_id: Field<N>) -> Result<Self> {
        let mut owner = self.clone();
        let alias = owner.alias.as_mut().ok_or_else(|| anyhow!("Missing program alias"))?;
        ensure!(key.public_key() == alias.public_key, "Wrong program signing key");
        let signer = TAddress::from_ml_dsa_65_public_key(&alias.public_key)?;
        let mut intent = Self::assignment(alias.genesis, alias.program, self.address, signer)?;
        deployment_id.write_le(&mut intent)?;
        alias.authorization = key.sign_owner_action::<N>(alias.genesis, &intent)?;
        Ok(owner)
    }

    /// Returns the signing identity committed to by a paired deployment.
    pub fn alias_signer(&self) -> Result<Option<TAddress>> {
        self.alias.as_ref().map(|alias| TAddress::from_ml_dsa_65_public_key(&alias.public_key)).transpose()
    }

    /// Returns the chain and program to which the assignment applies.
    pub fn alias_scope(&self) -> Option<(N::BlockHash, ProgramID<N>)> {
        self.alias.as_ref().map(|alias| (alias.genesis, alias.program))
    }

    /// Checks both signatures. The VM separately checks the registered key against the last accepted edition.
    pub fn verify(&self, deployment_id: Field<N>) -> bool {
        let Some(alias) = &self.alias else { return self.signature.verify(&self.address, &[deployment_id]) };
        let Ok(Some(signer)) = self.alias_signer() else { return false };
        let Ok(mut intent) = Self::assignment(alias.genesis, alias.program, self.address, signer) else { return false };
        N::CREDITS_T_ACTIVATION_HEIGHT.is_some()
            && self.signature.verify_bytes(&self.address, &intent)
            && deployment_id.write_le(&mut intent).is_ok()
            && signer.verify_owner_action::<N>(alias.genesis, &alias.public_key, &intent, &alias.authorization).is_ok()
    }
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use super::*;
    use snarkvm_console_network::MainnetV0;

    use std::sync::OnceLock;

    type CurrentNetwork = MainnetV0;

    pub(crate) fn sample_program_owner() -> ProgramOwner<CurrentNetwork> {
        static INSTANCE: OnceLock<ProgramOwner<CurrentNetwork>> = OnceLock::new();
        INSTANCE
            .get_or_init(|| {
                // Initialize the RNG.
                let rng = &mut TestRng::default();

                // Initialize a private key.
                let private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();

                // Initialize a deployment ID.
                let deployment_id: Field<CurrentNetwork> = rng.random();

                // Return the program owner.
                ProgramOwner::new(&private_key, deployment_id, rng).unwrap()
            })
            .clone()
    }

    #[test]
    fn test_verify_program_owner() {
        // Initialize the RNG.
        let rng = &mut TestRng::default();

        // Initialize a private key.
        let private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();

        // Initialize a deployment ID.
        let deployment_id: Field<CurrentNetwork> = rng.random();

        // Construct the program owner.
        let owner = ProgramOwner::new(&private_key, deployment_id, rng).unwrap();
        // Ensure that the program owner is verified for the given deployment ID.
        assert!(owner.verify(deployment_id));

        // Ensure that the program owner is not verified for a different deployment ID.
        let incorrect_deployment_id: Field<CurrentNetwork> = rng.random();
        assert!(!owner.verify(incorrect_deployment_id));
    }
}
