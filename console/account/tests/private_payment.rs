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

use snarkvm_console_account::{
    MlDsa65SigningKey,
    PaymentAddress,
    PrivatePayment,
    RecordDecryptionKey,
    Result,
    TAddress,
    TestRng,
    ToBytes,
    ZAddress,
    anyhow,
};
use snarkvm_console_network::MainnetV0;

#[test]
fn two_recipients_rotation_and_spend() -> Result<()> {
    let rng = &mut TestRng::fixed(843);
    let maya = MlDsa65SigningKey::from_seed(&[41; 32]);
    let issuer = MlDsa65SigningKey::from_seed(&[42; 32]);
    let owner = TAddress::from_ml_dsa_65_public_key(&maya.public_key())?;
    let other = TAddress::from_ml_dsa_65_public_key(&issuer.public_key())?;
    let old = RecordDecryptionKey::from_seed(&[3; 64]);
    let compliance = RecordDecryptionKey::generate(rng);
    let rotated = RecordDecryptionKey::generate(rng);
    let long = old.destination(owner)?;
    let destination = long.to_string().parse::<PaymentAddress<MainnetV0>>()?;
    let genesis = Default::default();
    let attestation = long.sign_binding::<MainnetV0>(genesis, 1, &maya)?;
    let checked = destination.private_destination()?;
    checked.verify_binding::<MainnetV0>(genesis, 1, owner, &maya.public_key(), &attestation)?;
    let audit = compliance.destination(other)?;
    let outputs = [(checked, 10_000_000), (&audit, 10_000_000)];
    let payment = PrivatePayment::seal([1; 32], &outputs, rng)?;
    let id = payment.delivery_id();
    let bytes = payment.as_bytes();
    assert_eq!(bytes.len(), 34 + 2 * 1189);
    let received = PrivatePayment::decode(bytes, &id)?;
    assert_eq!(received.open(0, owner, &old)?, 10_000_000);
    assert_eq!(received.open(1, other, &compliance)?, 10_000_000);
    assert!(received.open(1, owner, &old).is_err());
    assert!(received.open(0, other, &old).is_err());
    assert!(received.open(0, owner, &rotated).is_err());
    assert!(received.open(2, owner, &old).is_err());
    assert!(PrivatePayment::seal([1; 32], &[], rng).is_err());
    assert!(PrivatePayment::decode(&bytes[..bytes.len() - 1189], &id).is_err());
    assert!(PrivatePayment::decode(&[bytes, &[0]].concat(), &id).is_err());
    for offset in [0, 32, 34, 34 + 1088, 34 + 1100, bytes.len() - 1] {
        let mut modified = bytes.to_vec();
        modified[offset] ^= 1;
        assert!(PrivatePayment::decode(&modified, &id).is_err());
    }

    let current = rotated.destination(owner)?;
    assert_eq!(current.signing_identity(), long.signing_identity());
    let later = PrivatePayment::seal([2; 32], &[(&current, 1_000_000)], rng)?;
    assert_eq!(later.open(0, owner, &rotated)?, 1_000_000);
    assert!(later.open(0, owner, &old).is_err());
    assert_eq!(received.open(0, owner, &RecordDecryptionKey::from_seed(&[3; 64]))?, 10_000_000);

    let intent = received.spend_intent(0, other)?;
    let signature = maya.sign_owner_action::<MainnetV0>(genesis, &intent)?;
    owner.verify_owner_action::<MainnetV0>(genesis, &maya.public_key(), &intent, &signature)?;
    let forged = issuer.sign_owner_action::<MainnetV0>(genesis, &intent)?;
    assert!(owner.verify_owner_action::<MainnetV0>(genesis, &issuer.public_key(), &intent, &forged).is_err());
    for changed in [received.spend_intent(1, other)?, received.spend_intent(0, owner)?, later.spend_intent(0, other)?] {
        assert!(owner.verify_owner_action::<MainnetV0>(genesis, &maya.public_key(), &changed, &signature).is_err());
    }
    Ok(())
}

#[test]
#[ignore = "requires Node.js 24.7 or newer with ML-KEM-768"]
fn private_payment_interop() -> Result<()> {
    use std::{
        io::{Read, Write},
        process::{Command, Stdio},
    };

    // Node keeps the KEM secret and independently decrypts the Rust wallet's output.
    let mut child = Command::new("node")
        .args(["-e", r#"
            const c = require('node:crypto');
            const assert = require('node:assert/strict');
            const {publicKey, privateKey} = c.generateKeyPairSync('ml-kem-768');
            const key = publicKey.export({type:'spki', format:'der'}).subarray(-1184);
            process.stdout.write(key);
            const input = require('node:fs').readFileSync(0);
            const address = input.subarray(0, 1249);
            assert.deepEqual(address.subarray(65), key);
            const envelope = input.subarray(1249);
            assert.equal(envelope.readUInt16LE(32), 1);
            const output = envelope.subarray(34);
            const kem = output.subarray(0, 1088);
            const secret = c.decapsulate(privateKey, kem);
            const aes = c.createDecipheriv('aes-256-gcm', secret, output.subarray(1088, 1100));
            aes.setAAD(Buffer.concat([Buffer.from('aleo/pq/output/v1'), envelope.subarray(0,34), Buffer.alloc(2), address, kem]));
            aes.setAuthTag(output.subarray(-16));
            const plain = Buffer.concat([aes.update(output.subarray(1100, -16)), aes.final()]);
            assert.deepEqual(plain.subarray(0, 65), address.subarray(0, 65));
            assert.equal(plain.readBigUInt64LE(65), 10000000n);
        "#])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut sender = child.stdin.take().ok_or_else(|| anyhow!("Missing sender pipe"))?;
    let mut key = [0; 1184];
    child.stdout.take().ok_or_else(|| anyhow!("Missing wallet pipe"))?.read_exact(&mut key)?;
    let maya = MlDsa65SigningKey::from_seed(&[41; 32]);
    let long = ZAddress::new(TAddress::from_ml_dsa_65_public_key(&maya.public_key())?, key)?;
    let payment = PrivatePayment::seal([3; 32], &[(&long, 10_000_000)], &mut TestRng::fixed(42))?;
    long.write_le(&mut sender)?;
    sender.write_all(payment.as_bytes())?;
    drop(sender);
    assert!(child.wait()?.success());
    Ok(())
}

#[test]
fn account_address_uses_ordered_key_digests() -> Result<()> {
    use blake2::{Blake2b512, Digest};
    use snarkvm_console_account::{Address, Field, FromBits, SizeInDataBits, ToBits};
    use snarkvm_console_network::{Network, TestnetV0, prelude::FromBytes};
    let signer = |n| TAddress::from_ml_dsa_65_public_key(&MlDsa65SigningKey::from_seed(&[n; 32]).public_key());
    let key = RecordDecryptionKey::from_seed(&[8; 64]);
    let destination = key.destination(signer(1)?)?;
    let genesis = Default::default();
    let address = destination.account_address::<MainnetV0>(genesis)?;
    assert_eq!(address.to_string().len(), 63);
    assert_eq!(address, address.to_string().parse()?);
    assert_ne!(address, key.destination(signer(2)?)?.account_address::<MainnetV0>(genesis)?);
    assert_ne!(
        address,
        RecordDecryptionKey::from_seed(&[9; 64]).destination(signer(1)?)?.account_address::<MainnetV0>(genesis)?
    );
    assert_eq!(address.to_string(), destination.account_address::<TestnetV0>(Default::default())?.to_string());
    let other = <MainnetV0 as Network>::BlockHash::from_bytes_le(&[1; 32])?;
    assert_eq!(address, destination.account_address::<MainnetV0>(other)?);

    let verifying = MlDsa65SigningKey::from_seed(&[1; 32]).public_key();
    let signing = Blake2b512::new().chain_update([1]).chain_update(verifying).finalize();
    let sharing =
        Blake2b512::new().chain_update(b"aleo/pq/sharing/v1").chain_update(destination.encryption_key()).finalize();
    let fields = [signing.as_slice(), sharing.as_slice()]
        .concat()
        .to_bits_le()
        .chunks(Field::<MainnetV0>::size_in_data_bits())
        .map(Field::from_bits_le)
        .collect::<Result<Vec<_>>>()?;
    assert_eq!(address, Address::new(MainnetV0::hash_to_group_psd8(&fields)?));
    let digest: [u8; 64] = signing.into();
    assert_eq!(destination.key_digest()?, digest);
    let public_key = *destination.encryption_key();
    assert_eq!(ZAddress::from_account_parts(address, digest, public_key)?, destination);
    let mut wrong = digest;
    wrong[63] ^= 1;
    assert!(ZAddress::from_account_parts(address, wrong, public_key).is_err());
    let other_key = *RecordDecryptionKey::from_seed(&[9; 64]).destination(signer(1)?)?.encryption_key();
    assert!(ZAddress::from_account_parts(address, digest, other_key).is_err());
    assert!(ZAddress::from_account_parts(address, digest, [255; 1184]).is_err());
    Ok(())
}

#[test]
fn account_note_rejects_mismatched_keys_and_ciphertext() -> Result<()> {
    use snarkvm_console_account::{AccountNote, Field, FromBytes, One};
    let rng = &mut TestRng::fixed(553);
    let signer = TAddress::from_ml_dsa_65_public_key(&MlDsa65SigningKey::generate(rng).public_key())?;
    let key = RecordDecryptionKey::generate(rng);
    let destination = key.destination(signer)?;
    let genesis = Default::default();
    let owner = destination.account_address::<MainnetV0>(genesis)?;
    let other = RecordDecryptionKey::generate(rng);
    let other_owner = other.destination(signer)?.account_address::<MainnetV0>(genesis)?;
    assert!(AccountNote::seal(genesis, owner, &destination, 0, rng).is_err());
    let (note, opening) = AccountNote::seal(genesis, owner, &destination, u64::MAX, rng)?;
    assert_eq!(note.commitment, opening.commitment()?);
    let bytes = note.to_bytes_le()?;
    assert_eq!(bytes.len(), AccountNote::<MainnetV0>::SIZE_IN_BYTES);
    assert_eq!(note, AccountNote::from_bytes_le(&bytes)?);
    assert_eq!(note.open(genesis, owner, &destination, &key)?.amount, u64::MAX);
    assert!(note.open(genesis, other_owner, &destination, &key).is_err());
    assert!(note.open(genesis, owner, &destination, &other).is_err());
    let mut changed = note.clone();
    changed.kem[0] ^= 1;
    assert!(changed.open(genesis, owner, &destination, &key).is_err());
    let mut changed = note.clone();
    changed.encrypted += Field::one();
    assert!(changed.open(genesis, owner, &destination, &key).is_err());
    let mut changed = note;
    changed.commitment += Field::one();
    assert!(changed.open(genesis, owner, &destination, &key).is_err());
    Ok(())
}

#[test]
fn account_seed_recovers_both_keys_and_checks_owner() -> Result<()> {
    use blake2::{Blake2b512, Digest};
    use snarkvm_console_account::{AccountKeys, Address, AliasRegistry, FromBytes, PrivateKey};
    use snarkvm_console_network::Network;
    type N = MainnetV0;
    let genesis = Default::default();
    let seed = [32; 64];
    let keys = AccountKeys::from_seed(&seed);
    let destination = keys.destination()?;
    let signing = Blake2b512::new().chain_update(b"aleo/pq/wallet/ml-dsa-65/v1").chain_update(seed).finalize();
    let viewing = Blake2b512::new().chain_update(b"aleo/pq/wallet/ml-kem-768/v1").chain_update(seed).finalize();
    let signer = MlDsa65SigningKey::from_seed(signing[..32].try_into()?);
    let viewer = RecordDecryptionKey::from_seed(&viewing.into());
    assert_eq!(viewer.destination(TAddress::from_ml_dsa_65_public_key(&signer.public_key())?)?, destination);
    let address = destination.account_address::<N>(genesis)?;
    let restored = AccountKeys::restore(genesis, address, &seed, None)?;
    assert_eq!(restored.destination()?, destination);
    assert!(AccountKeys::restore(genesis, address, &[33; 64], None).is_err());
    let mut rng = TestRng::fixed(770);
    let (wallet, backup) = AccountKeys::generate(&mut rng);
    let generated = wallet.destination()?.derived_address::<N>()?;
    assert_eq!(AccountKeys::restore(genesis, generated, &backup, None)?.destination()?, wallet.destination()?);
    let owner = Address::<N>::try_from(&PrivateKey::new(&mut rng)?)?;
    let leaf =
        AliasRegistry::migration_leaf(genesis, owner, destination.signing_identity(), destination.sharing_digest())?;
    let tree = N::merkle_tree_psd::<32>(std::slice::from_ref(&leaf))?;
    let path = tree.prove(0, &leaf)?;
    let proof = Some((*tree.root(), &path));
    assert!(AccountKeys::restore(genesis, owner, &seed, None).is_err());
    assert!(AccountKeys::restore(genesis, owner, &[33; 64], proof).is_err());
    assert_eq!(AccountKeys::restore(genesis, owner, &seed, proof)?.destination()?, destination);
    let other = <N as Network>::BlockHash::from_bytes_le(&[1; 32])?;
    assert!(AccountKeys::restore(other, owner, &seed, proof).is_err());
    Ok(())
}

#[test]
fn migration_digest_covers_non_power_of_two_registries() -> Result<()> {
    use snarkvm_console_account::{AccountKeys, AliasRegistry, MigrationProof};
    use snarkvm_console_network::Network;
    type N = MainnetV0;
    let genesis = <N as Network>::BlockHash::default();
    let mut leaves = Vec::new();
    let mut accounts = Vec::new();
    for seed in [43, 44, 45] {
        let keys = AccountKeys::from_seed(&[seed; 64]);
        let destination = keys.destination()?;
        let owner = destination.account_address::<N>(genesis)?;
        leaves.push(AliasRegistry::<N>::migration_leaf(
            genesis,
            owner,
            destination.signing_identity(),
            destination.sharing_digest(),
        )?);
        accounts.push((owner, destination));
    }
    let (trusted, _) = MigrationProof::build(&leaves, None)?;
    assert_ne!(trusted, MigrationProof::build::<N>(&[], None)?.0);
    assert!(MigrationProof::build(&leaves, Some(3)).is_err());
    for (i, (owner, destination)) in accounts.iter().enumerate() {
        let (root, proof) = MigrationProof::build(&leaves, Some(i))?;
        assert_eq!(root, trusted);
        let mut proof = proof.ok_or_else(|| anyhow!("Missing path"))?;
        proof.verify::<N>(genesis, *owner, destination, &trusted)?;
        proof.siblings[31][63] ^= 1;
        assert!(proof.verify::<N>(genesis, *owner, destination, &trusted).is_err());
    }
    Ok(())
}
