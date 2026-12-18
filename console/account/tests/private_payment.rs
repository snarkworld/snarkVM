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
