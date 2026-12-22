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
    Field,
    MlDsa65SigningKey,
    P521SigningKey,
    Result,
    TestRng,
    ZAddress,
    ZPayment,
    ZRecord,
    ZSigningKey,
    ZViewKey,
    p521_builtin_public_key,
};
use snarkvm_console_network::{MainnetV0, Network, TestnetV0};

type N = TestnetV0;

#[test]
fn one_input_payment_change_and_followup() -> Result<()> {
    let rng = &mut TestRng::fixed(245);
    let genesis = Default::default();
    let alice = MlDsa65SigningKey::from_seed(&[1; 32]);
    let alice_view = ZViewKey::from_seed(&[2; 64]);
    let a = ZAddress::from_ml_dsa_65_public_key(
        &alice.public_key(),
        &alice_view.public_key(),
        alice_view.serial_commitment()?,
    )?;
    let bob = P521SigningKey::from_slice(&[3; 65])?;
    let bob_view = ZViewKey::generate(rng);
    let b = ZAddress::from_p521_public_key(
        &p521_builtin_public_key(&bob),
        &bob_view.public_key(),
        bob_view.serial_commitment()?,
    )?;
    let original = ZPayment::<N>::seal(genesis, &[(&a, 10_000_000), (&a, 10_000_000)], rng)?;
    let backup = ZViewKey::from_seed(&[2; 64]);
    let note = original.open(0, &a, &backup)?;
    let sibling = original.open(1, &a, &backup)?;
    assert_eq!(note.amount(), 10_000_000);
    let signer = ZSigningKey::MlDsa65(&alice);
    assert!(note.spend(&b, 0, signer, rng).is_err());
    assert!(note.spend(&b, 10_000_001, signer, rng).is_err());
    assert!(note.spend(&b, 1, ZSigningKey::P521(&bob), rng).is_err());
    assert!(note.spend(&b, 1, ZSigningKey::MlDsa65(&MlDsa65SigningKey::from_seed(&[4; 32])), rng).is_err());
    let (payment, signature) = note.spend(&b, 4_000_000, signer, rng)?;
    assert_eq!(payment.output_count(), 2);
    let received = ZPayment::<N>::decode(genesis, payment.as_bytes(), &payment.id())?;
    note.verify_spend(&received, &signature)?;
    assert!(sibling.verify_spend(&received, &signature).is_err());
    assert!(note.verify_spend(&original, &signature).is_err());
    assert!(received.open(0, &a, &alice_view).is_err());
    assert!(received.open(1, &b, &bob_view).is_err());
    assert_eq!(received.open(1, &a, &alice_view)?.amount(), 6_000_000);
    let paid = received.open(0, &b, &bob_view)?;
    assert_eq!(paid.amount(), 4_000_000);
    let (returned, sig) = paid.spend(&a, 4_000_000, ZSigningKey::P521(&bob), rng)?;
    paid.verify_spend(&returned, &sig)?;
    assert_eq!(returned.output_count(), 1);
    assert_eq!(returned.open(0, &a, &alice_view)?.amount(), 4_000_000);
    assert!(paid.verify_spend(&original, &sig).is_err());
    assert!(paid.verify_spend(&returned, &signature).is_err());
    Ok(())
}

#[test]
fn authenticated_delivery_and_key_separation() -> Result<()> {
    let rng = &mut TestRng::fixed(244);
    let genesis = Default::default();
    let owner = MlDsa65SigningKey::from_seed(&[1; 32]).public_key();
    let view = ZViewKey::generate(rng);
    let dest = ZAddress::from_ml_dsa_65_public_key(&owner, &view.public_key(), view.serial_commitment()?)?;
    let rotated = ZViewKey::generate(rng);
    let later = ZAddress::from_ml_dsa_65_public_key(&owner, &rotated.public_key(), rotated.serial_commitment()?)?;
    let other = ZAddress::from_ml_dsa_65_public_key(
        &MlDsa65SigningKey::from_seed(&[7; 32]).public_key(),
        &view.public_key(),
        view.serial_commitment()?,
    )?;
    assert!(ZPayment::<N>::seal(genesis, &[], rng).is_err());
    assert!(ZPayment::<N>::seal(genesis, &[(&dest, 0)], rng).is_err());
    let payment = ZPayment::<N>::seal(genesis, &[(&dest, u64::MAX)], rng)?;
    assert_eq!(payment.open(0, &dest, &view)?.amount(), u64::MAX);
    assert!(payment.open(1, &dest, &view).is_err());
    assert!(payment.open(0, &dest, &rotated).is_err());
    assert!(payment.open(0, &later, &rotated).is_err());
    assert!(payment.open(0, &other, &view).is_err());
    let bytes = payment.as_bytes();
    let id = payment.id();
    assert_ne!(id, ZPayment::<N>::seal(genesis, &[(&dest, u64::MAX)], rng)?.id());
    assert!(ZPayment::<MainnetV0>::decode(Default::default(), bytes, &id).is_err());
    let another: <N as Network>::BlockHash = Field::<N>::from_u64(42).into();
    assert!(ZPayment::<N>::decode(another, bytes, &id).is_err());
    assert!(ZPayment::<N>::decode(genesis, &bytes[..bytes.len() - 1], &id).is_err());
    assert!(ZPayment::<N>::decode(genesis, &[bytes, &[0]].concat(), &id).is_err());
    for offset in [0, 1, 3, 35, 35 + 1088, 35 + 1100, bytes.len() - 1] {
        let mut bad = bytes.to_vec();
        bad[offset] ^= 1;
        assert!(ZPayment::<N>::decode(genesis, &bad, &id).is_err());
    }
    Ok(())
}

#[test]
#[ignore = "requires Node.js 24.7 or newer with ML-KEM-768"]
fn z_payment_interop() -> Result<()> {
    use snarkvm_console_account::{ToBytes, anyhow};
    use std::{
        io::Write,
        process::{Command, Stdio},
    };

    // The peer reconstructs the long address from the independent hashes and a fixed FIPS 203 seed.
    let script = r#"
        const c = require('node:crypto');
        const assert = require('node:assert/strict');
        const input = require('node:fs').readFileSync(0);
        const ml = input.subarray(0,1952);
        const address = input.subarray(1952,3330);
        const bytes = input.subarray(3330);
        const secret = c.createPrivateKey({
            key: Buffer.concat([Buffer.from('3054020100300b060960864801650304040204428040','hex'),Buffer.alloc(64,3)]),
            format: 'der', type: 'pkcs8'
        });
        const pub = c.createPublicKey(secret);
        const view = pub.export({format:'der',type:'spki'}).subarray(-1184);
        // Independent personalized BLAKE2b vectors for the ACVP key and this ML-KEM seed.
        const spend = Buffer.from('d3f4586506bf447a5237b39cf786d5e8c4b262ae0e81f23fb9f8504c1422b3e1f6e191c0d596607ee488581d32f8284eb3861d5d26f2564ad14b095a005a2710','hex');
        const nk = Buffer.from('a4778d7b70e1d9ccadeff738c8f2f31dd73de2c3899214e953f06b8e1b613de29b4dda569173e3f9da641463d13b4b0c8a528b64489898ca4f553c0846824f53','hex');
        const idHash = Buffer.from('95c76eeced3983fc5103d16adf6bd3f9feb6f7d82aae07a134e465db419e5d1bed03440d959c9293e894727d9a0a4ad5d73016127e6eacae96b64851b8f69633','hex');
        assert.equal(c.createHash('sha256').update(ml).digest('hex'),'2e1ce7bf4fa9e8fe95222ee73e72656b3fda0c15b5f0fc0f5906f4a20254c9e7');
        assert.deepEqual(address,Buffer.concat([Buffer.from([1]),idHash,spend,Buffer.from([1]),nk,view]));
        const chain = Buffer.concat([Buffer.from([1,0]),Buffer.alloc(32)]);
        const aad = (header,kem) => Buffer.concat([Buffer.from('aleo/z/output/v0'),chain,header,Buffer.alloc(2),address,kem]);
        assert.equal(bytes.length,35+1088+12+8+16);
        assert.deepEqual(bytes.subarray(0,3),Buffer.from([0,1,0]));
        const kem = bytes.subarray(35,1123);
        const aes = c.createDecipheriv('aes-256-gcm',c.decapsulate(secret,kem),bytes.subarray(1123,1135));
        aes.setAAD(aad(bytes.subarray(0,35),kem));
        aes.setAuthTag(bytes.subarray(-16));
        const plaintext = Buffer.concat([aes.update(bytes.subarray(1135,-16)),aes.final()]);
        assert.equal(plaintext.readBigUInt64LE(),10000000n);

        const {sharedKey,ciphertext} = c.encapsulate(pub);
        const nonce = c.randomBytes(12);
        const header = Buffer.concat([Buffer.from([0,1,0]),c.randomBytes(32)]);
        const reply = c.createCipheriv('aes-256-gcm',sharedKey,nonce);
        reply.setAAD(aad(header,ciphertext));
        plaintext.writeBigUInt64LE(4000000n);
        const delivery = Buffer.concat([header,ciphertext,nonce,reply.update(plaintext),reply.final(),reply.getAuthTag()]);
        const id = c.createHash('blake2b512').update('aleo/z/payment/v0').update(chain).update(delivery).digest();
        process.stdout.write(Buffer.concat([id,delivery]));
    "#;
    let ml = include_bytes!("fixtures/ml-dsa-65-case-26.pk");
    let view = ZViewKey::from_seed(&[3; 64]);
    let dest = ZAddress::from_ml_dsa_65_public_key(ml, &view.public_key(), view.serial_commitment()?)?;
    let genesis = Default::default();
    let payment = ZPayment::<N>::seal(genesis, &[(&dest, 10_000_000)], &mut TestRng::fixed(32))?;
    let mut child = Command::new("node").args(["-e", script]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    let mut pipe = child.stdin.take().ok_or_else(|| anyhow!("Missing wallet pipe"))?;
    pipe.write_all(ml)?;
    dest.write_le(&mut pipe)?;
    pipe.write_all(payment.as_bytes())?;
    drop(pipe);
    let output = child.wait_with_output()?;
    assert!(output.status.success());
    let (id, bytes) = output.stdout.split_at(64);
    let response = ZPayment::<N>::decode(genesis, bytes, id.try_into()?)?;
    assert_eq!(response.open(0, &dest, &view)?.amount(), 4_000_000);
    Ok(())
}

#[test]
fn spend_witnesses_bind_chain_signer_and_signature_domain() -> Result<()> {
    use snarkvm_console_account::{ZAuthorization, sign_ml_dsa_65_builtin_call, sign_p521_builtin_call};
    let rng = &mut TestRng::fixed(677);
    let genesis = Default::default();
    let other: <N as Network>::BlockHash = Field::<N>::from_u64(77).into();
    let view = ZViewKey::generate(rng);
    let ml = MlDsa65SigningKey::from_seed(&[1; 32]);
    let ec = P521SigningKey::from_slice(&[2; 65])?;
    for signer in [ZSigningKey::MlDsa65(&ml), ZSigningKey::P521(&ec)] {
        let dest = signer.address(&view)?;
        let original = ZPayment::<N>::seal(genesis, &[(&dest, 7)], rng)?;
        let note = original.open(0, &dest, &view)?;
        let (payment, mut auth) = note.spend(&dest, 7, signer, rng)?;
        note.verify_spend(&payment, &auth)?;
        let changed = ZPayment::<N>::seal(other, &[(&dest, 7)], rng)?;
        assert!(note.verify_spend(&changed, &auth).is_err());
        let intent = [original.id().as_slice(), &0u16.to_le_bytes(), &payment.id()].concat();
        match &mut auth {
            ZAuthorization::P521 { signature, .. } => *signature = sign_p521_builtin_call(&ec, &intent)?,
            ZAuthorization::MlDsa65 { signature, .. } => **signature = sign_ml_dsa_65_builtin_call(&ml, &intent)?,
        }
        assert!(note.verify_spend(&payment, &auth).is_err());
    }
    Ok(())
}

#[test]
fn ledger_record_requires_the_exact_recipient_and_chain() -> Result<()> {
    let rng = &mut TestRng::fixed(249);
    let key = MlDsa65SigningKey::from_seed(&[7; 32]);
    let view = ZViewKey::generate(rng);
    let rotated = ZViewKey::generate(rng);
    let owner = ZSigningKey::MlDsa65(&key).address(&view)?;
    let other = ZAddress::from_ml_dsa_65_public_key(
        &MlDsa65SigningKey::from_seed(&[8; 32]).public_key(),
        &view.public_key(),
        view.serial_commitment()?,
    )?;
    let genesis = Default::default();
    assert!(ZRecord::<N>::seal(genesis, &owner, 0, rng).is_err());
    let (record, original) = ZRecord::<N>::seal(genesis, &owner, u64::MAX, rng)?;
    let opening = record.open(genesis, &owner, &view)?;
    assert_eq!(opening.amount, u64::MAX);
    assert!(original.nullifier().is_err());
    assert_eq!(opening.nullifier()?, record.open(genesis, &owner, &view)?.nullifier()?);
    let (second, _) = ZRecord::<N>::seal(genesis, &owner, u64::MAX, rng)?;
    assert_ne!(opening.nullifier()?, second.open(genesis, &owner, &view)?.nullifier()?);
    assert!(record.open(Field::<N>::from_u64(1).into(), &owner, &view).is_err());
    assert!(record.open(genesis, &other, &view).is_err());
    assert!(record.open(genesis, &owner, &rotated).is_err());
    assert!(record.open(genesis, &ZSigningKey::MlDsa65(&key).address(&rotated)?, &rotated).is_err());
    let seed = view.to_seed()?;
    let shared = ZViewKey::from_seed(&seed).with_serial_key([5; 64]);
    let alternate = ZSigningKey::MlDsa65(&key).address(&shared)?;
    assert_eq!(alternate.view_public_key(), owner.view_public_key());
    assert!(record.open(genesis, &owner, &shared).is_err());
    let (delivery, _) = ZRecord::<N>::seal(genesis, &alternate, 12, rng)?;
    assert!(delivery.open(genesis, &alternate, &view).is_err());
    assert_eq!(delivery.open(genesis, &alternate, &shared)?.amount, 12);
    let mut changed = record.clone();
    changed.kem[0] ^= 1;
    assert!(changed.open(genesis, &owner, &view).is_err());
    let mut changed = record.clone();
    changed.encrypted -= Field::from_u64(1);
    assert!(changed.open(genesis, &owner, &view).is_err());
    let mut changed = record;
    changed.commitment += Field::from_u64(1);
    assert!(changed.open(genesis, &owner, &view).is_err());
    Ok(())
}
