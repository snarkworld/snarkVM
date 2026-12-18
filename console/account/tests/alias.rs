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

use snarkvm_console_account::{Address, MlDsa65SigningKey, Result, TAddress};
use snarkvm_console_network::MainnetV0;

#[test]
fn alias_registration_and_spend_are_bound_to_both_keys_and_chain() -> Result<()> {
    use snarkvm_console_account::{AliasRegistration, AliasRegistry, Field, PrivateKey, TestRng};
    let genesis = Field::<MainnetV0>::from_u64(19).into();
    let mut registry = AliasRegistry::<MainnetV0>::new(genesis)?;
    let maya = PrivateKey::try_from(Field::from_u64(13))?;
    let other = PrivateKey::try_from(Field::from_u64(17))?;
    let owner = Address::try_from(&maya)?;
    let second = Address::try_from(&other)?;
    let new = MlDsa65SigningKey::from_seed(&[9; 32]);
    let attacker = MlDsa65SigningKey::from_seed(&[10; 32]);
    let rng = &mut TestRng::fixed(23);
    let pair = AliasRegistration::sign(genesis, &maya, &new, rng)?;
    let alternate = AliasRegistration::sign(genesis, &other, &attacker, rng)?;
    let mut fork = AliasRegistry::new(Field::<MainnetV0>::from_u64(20).into())?;
    assert!(fork.register(&pair).is_err());
    let mut forged = pair.clone();
    forged.legacy_signature = alternate.legacy_signature;
    assert!(registry.register(&forged).is_err());
    let mut forged = pair.clone();
    forged.signature[0] ^= 1;
    assert!(registry.register(&forged).is_err());
    assert!(registry.allows_legacy(owner));
    assert!(registry.registered_signer(owner).is_none());
    registry.register(&pair)?;
    assert!(!registry.allows_legacy(owner));
    assert!(registry.register(&pair).is_err());
    assert!(registry.register(&AliasRegistration::sign(genesis, &maya, &attacker, rng)?).is_err());
    assert!(registry.register(&AliasRegistration::sign(genesis, &other, &new, rng)?).is_err());
    let intent = b"maya.aleo/upgrade/v2";
    let stale = registry.prove(owner, &new, intent)?;
    registry.register(&alternate)?;
    assert!(registry.authorize(owner, intent, &stale).is_err());
    registry.close();
    let linked = registry.registered_signer(owner).expect("Maya registered a signer");
    assert_eq!(linked, TAddress::from_ml_dsa_65_public_key(&new.public_key())?);
    let destination = snarkvm_console_account::ZAddress::new(linked, [0x11; 1184])?;
    let binding = destination.sign_binding::<MainnetV0>(genesis, 1, &new)?;
    destination.verify_binding::<MainnetV0>(genesis, 1, linked, &new.public_key(), &binding)?;
    let unrelated = registry.registered_signer(second).expect("The second owner registered a signer");
    assert!(destination.verify_binding::<MainnetV0>(genesis, 1, unrelated, &new.public_key(), &binding).is_err());
    assert!(registry.prove(owner, &attacker, intent).is_err());
    let proof = registry.prove(owner, &new, intent)?;
    assert!(registry.authorize(second, intent, &proof).is_err());
    assert!(registry.authorize(owner, b"maya.aleo/upgrade/v3", &proof).is_err());
    let mut wrong_signature = proof.clone();
    wrong_signature.signature[0] ^= 1;
    assert!(registry.authorize(owner, intent, &wrong_signature).is_err());
    let mut wrong_path = proof.clone();
    wrong_path.path = registry.prove(second, &attacker, intent)?.path;
    assert!(registry.authorize(owner, intent, &wrong_path).is_err());
    registry.authorize(owner, intent, &proof)?;
    assert!(registry.authorize(owner, intent, &proof).is_err());
    let late = PrivateKey::try_from(Field::from_u64(21))?;
    let unregistered = Address::try_from(&late)?;
    assert!(!registry.allows_legacy(unregistered));
    assert!(registry.register(&AliasRegistration::sign(genesis, &late, &new, rng)?).is_err());
    assert!(registry.prove(unregistered, &new, intent).is_err());

    let newcomer = MlDsa65SigningKey::from_seed(&[11; 32]);
    let identity = TAddress::from_ml_dsa_65_public_key(&newcomer.public_key())?;
    let action = b"new-account.aleo/initialize/0";
    let signature = newcomer.sign_owner_action::<MainnetV0>(genesis, action)?;
    identity.verify_owner_action::<MainnetV0>(genesis, &newcomer.public_key(), action, &signature)?;
    assert!(identity.verify_ml_dsa_65_builtin_call(&newcomer.public_key(), action, &signature).is_err());
    assert!(
        identity
            .verify_owner_action::<MainnetV0>(Default::default(), &newcomer.public_key(), action, &signature)
            .is_err()
    );
    Ok(())
}
