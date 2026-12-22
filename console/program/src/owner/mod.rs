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

use snarkvm_console_account::{Address, IdentitySignature, KemBinding, PrivateKey, Signature, TAddress, ZSigningKey};
use snarkvm_console_network::Network;
use snarkvm_console_types::prelude::*;

#[derive(Clone, PartialEq, Eq, Hash)]
pub enum ProgramOwner<N: Network> {
    Legacy(Address<N>, Signature<N>),
    Transfer {
        genesis: N::BlockHash,
        previous: Address<N>,
        signature: Signature<N>,
        successor: TAddress,
    },
    Identity {
        genesis: N::BlockHash,
        signature: IdentitySignature,
        /// Only the handoff edition includes the departing administrator's approval.
        previous: Option<(Address<N>, Signature<N>)>,
    },
}

impl<N: Network> ProgramOwner<N> {
    pub fn new<R: Rng + CryptoRng>(private_key: &PrivateKey<N>, deployment_id: Field<N>, rng: &mut R) -> Result<Self> {
        Ok(Self::Legacy(Address::try_from(private_key)?, private_key.sign(&[deployment_id], rng)?))
    }

    pub fn from(address: Address<N>, signature: Signature<N>) -> Self {
        Self::Legacy(address, signature)
    }

    pub const fn legacy_address(&self) -> Option<Address<N>> {
        match self {
            Self::Legacy(address, _) => Some(*address),
            _ => None,
        }
    }

    pub fn identity_owner(&self) -> Option<TAddress> {
        match self {
            Self::Identity { signature, .. } => Some(signature.identity()),
            Self::Transfer { successor, .. } => Some(*successor),
            _ => None,
        }
    }

    pub fn address(&self) -> crate::Literal<N> {
        match self {
            Self::Legacy(address, _) => crate::Literal::Address(*address),
            Self::Identity { signature, .. } => crate::Literal::Transparent(signature.identity()),
            Self::Transfer { successor, .. } => crate::Literal::Transparent(*successor),
        }
    }

    fn transcript(genesis: N::BlockHash, id: Field<N>, previous: Option<Address<N>>) -> Result<Vec<u8>> {
        let mut bytes = b"aleo/transfer-program/v1".to_vec();
        N::ID.write_le(&mut bytes)?;
        genesis.write_le(&mut bytes)?;
        id.write_le(&mut bytes)?;
        previous.is_some().write_le(&mut bytes)?;
        if let Some(admin) = previous {
            admin.write_le(&mut bytes)?;
        }
        Ok(bytes)
    }

    /// Both parties authorize the same deployment ID, which commits to the successor and program checksum.
    pub fn authorize_identity<R: Rng + CryptoRng>(
        previous: Option<&PrivateKey<N>>,
        key: ZSigningKey<'_>,
        kem: KemBinding,
        genesis: N::BlockHash,
        deployment_id: Field<N>,
        rng: &mut R,
    ) -> Result<Self> {
        ensure!(N::IDENTITY_SIGNATURE_HEIGHT.is_some(), "Identity-signed deployments are inactive");
        let address = previous.map(Address::try_from).transpose()?;
        let message = Self::transcript(genesis, deployment_id, address)?;
        let signature = IdentitySignature::sign_deployment(key, kem, &message)?;
        let approval = previous.map(|key| key.sign_bytes(&message, rng)).transpose()?;
        Ok(Self::Identity { genesis, signature, previous: address.zip(approval) })
    }

    fn transfer_message(
        genesis: N::BlockHash,
        id: Field<N>,
        previous: Address<N>,
        successor: TAddress,
    ) -> Result<Vec<u8>> {
        let mut message = Self::transcript(genesis, id, Some(previous))?;
        successor.write_le(&mut message)?;
        Ok(message)
    }

    /// The current administrator signs the upgrade naming the next administrator.
    pub fn transfer<R: Rng + CryptoRng>(
        key: &PrivateKey<N>,
        successor: TAddress,
        genesis: N::BlockHash,
        deployment_id: Field<N>,
        rng: &mut R,
    ) -> Result<Self> {
        ensure!(N::CREDITS_T_ACTIVATION_HEIGHT.is_some(), "Identity owners are disabled");
        let previous = Address::try_from(key)?;
        let signature = key.sign_bytes(&Self::transfer_message(genesis, deployment_id, previous, successor)?, rng)?;
        Ok(Self::Transfer { genesis, previous, signature, successor })
    }

    fn is_enabled(&self) -> bool {
        match self {
            Self::Legacy(..) => true,
            Self::Transfer { .. } => N::CREDITS_T_ACTIVATION_HEIGHT.is_some(),
            Self::Identity { .. } => N::IDENTITY_SIGNATURE_HEIGHT.is_some(),
        }
    }

    pub fn verify(&self, deployment_id: Field<N>) -> bool {
        if !self.is_enabled() {
            return false;
        }
        match self {
            Self::Legacy(address, sig) => sig.verify(address, &[deployment_id]),
            Self::Transfer { genesis, previous, signature, successor } => {
                Self::transfer_message(*genesis, deployment_id, *previous, *successor)
                    .is_ok_and(|msg| signature.verify_bytes(previous, &msg))
            }
            Self::Identity { genesis, signature, previous } => {
                Self::transcript(*genesis, deployment_id, previous.map(|(a, _)| a)).is_ok_and(|bytes| {
                    signature.verify_deployment(&bytes)
                        && previous.as_ref().is_none_or(|(a, s)| s.verify_bytes(a, &bytes))
                })
            }
        }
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
    fn test_identity_program_owner() -> Result<()> {
        use snarkvm_console_account::{MlDsa65SigningKey, P521SigningKey};
        let rng = &mut TestRng::fixed(4055);
        let prior = PrivateKey::<CurrentNetwork>::new(rng)?;
        let ml = MlDsa65SigningKey::from_seed(&[9; 32]);
        let ec = P521SigningKey::from_slice(&[3; 65])?;
        let id = Field::from_u64(45);
        for signer in [ZSigningKey::MlDsa65(&ml), ZSigningKey::P521(&ec)] {
            let target = TAddress::from_signer(signer, KemBinding::NONE);
            let transfer = ProgramOwner::transfer(&prior, target, Default::default(), id, rng);
            if CurrentNetwork::CREDITS_T_ACTIVATION_HEIGHT.is_none() {
                assert!(transfer.is_err());
                continue;
            }
            let transfer = transfer?;
            assert!(transfer.verify(id));
            assert!(!transfer.verify(Field::from_u64(46)));
            assert_eq!(transfer, ProgramOwner::from_bytes_le(&transfer.to_bytes_le()?)?);
            assert_eq!(transfer, serde_json::from_str(&transfer.to_string())?);
            let mut other = transfer;
            if let ProgramOwner::Transfer { successor, .. } = &mut other {
                *successor = TAddress::from_signer(
                    ZSigningKey::MlDsa65(&MlDsa65SigningKey::from_seed(&[11; 32])),
                    KemBinding::NONE,
                );
            }
            assert!(!other.verify(id));
            let owner =
                ProgramOwner::authorize_identity(Some(&prior), signer, KemBinding::NONE, Default::default(), id, rng);
            if CurrentNetwork::IDENTITY_SIGNATURE_HEIGHT.is_none() {
                assert!(owner.is_err());
                continue;
            }
            let owner = owner?;
            assert_eq!(owner.identity_owner(), Some(target));
            assert!(owner.verify(id));
            assert!(!owner.verify(Field::from_u64(46)));
            let mut bytes = owner.to_bytes_le()?;
            assert_eq!(owner, ProgramOwner::from_bytes_le(&bytes)?);
            let flag = 1
                + 32
                + match &owner {
                    ProgramOwner::Identity { signature, .. } => signature.as_bytes().len(),
                    _ => unreachable!(),
                };
            bytes[flag] = 2;
            assert!(ProgramOwner::<CurrentNetwork>::from_bytes_le(&bytes).is_err());
            let mut json = serde_json::to_value(&owner)?;
            assert_eq!(owner, serde_json::from_value(json.clone())?);
            let obj = json.as_object_mut().expect("Serialized program owner is an object");
            obj.remove("signature");
            assert!(serde_json::from_value::<ProgramOwner<CurrentNetwork>>(json.clone()).is_err());
            json.as_object_mut().expect("Serialized program owner is an object").remove("address");
            let stripped: ProgramOwner<CurrentNetwork> = serde_json::from_value(json)?;
            assert!(!stripped.verify(id));
        }
        Ok(())
    }

    #[test]
    fn test_inactive_identity_deployment_signature() -> Result<()> {
        use snarkvm_console_account::MlDsa65SigningKey;
        if CurrentNetwork::IDENTITY_SIGNATURE_HEIGHT.is_some() {
            return Ok(());
        }
        let mut rng = TestRng::fixed(4055);
        let key = MlDsa65SigningKey::from_seed(&[5; 32]);
        let signer = ZSigningKey::MlDsa65(&key);
        let genesis = Default::default();
        let id = Field::from_u64(45);
        type Owner = ProgramOwner<CurrentNetwork>;
        assert!(Owner::authorize_identity(None, signer, KemBinding::NONE, genesis, id, &mut rng).is_err());
        let message = Owner::transcript(genesis, id, None)?;
        let signature = IdentitySignature::sign_deployment(signer, KemBinding::NONE, &message)?;
        let json = serde_json::json!({"genesis": genesis, "identity_signature": signature.to_string()});
        let bytes = [vec![2], genesis.to_bytes_le()?, signature.to_bytes_le()?, vec![0]].concat();
        let owner = Owner::Identity { genesis, signature, previous: None };
        assert!(!owner.verify(id));
        assert!(owner.to_bytes_le().is_err());
        assert!(serde_json::to_value(&owner).is_err());
        assert!(Owner::from_bytes_le(&bytes).is_err());
        assert!(serde_json::from_value::<Owner>(json).is_err());
        Ok(())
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
