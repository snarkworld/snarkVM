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

use sha2::{Digest, Sha256};

use snarkvm_console_account::{
    Address,
    FromBytes,
    LongBech32m,
    P521SigningKey,
    Result,
    TAddress,
    TestRng,
    ToBytes,
    ZAddress,
    ZViewKey,
    bech32,
    p521_builtin_public_key,
};
use snarkvm_console_network::MainnetV0;

const ML_DSA: &[u8; 1952] = include_bytes!("fixtures/ml-dsa-65-case-26.pk");

#[test]
fn v0_spend_hashes_and_view_rotation() -> Result<()> {
    let view = ZViewKey::from_seed(&[3; 64]);
    let public = view.public_key();
    let ml = ZAddress::from_ml_dsa_65_public_key(ML_DSA, &public, view.serial_commitment()?)?;
    let mut one = [0; 66];
    one[65] = 1;
    let key = P521SigningKey::from_slice(&one)?;
    let p521 = ZAddress::from_p521_public_key(&p521_builtin_public_key(&key), &public, view.serial_commitment()?)?;
    // Independent BLAKE2b-512 vectors for ACVP case 26 and the SEC 2 generator.
    assert_eq!(
        hex::encode(ml.spend_public_key()),
        "c4205cbbcd58d932dd862c3b0f715feb392cfb3921c195f1042c65efc0942616684eb471d5cbf892eb384ee1643d111eb25409b63b2e78bdc519935bac0529ab"
    );
    assert_eq!(
        hex::encode(p521.spend_public_key()),
        "8418fcaea6ae72cb5f386b14cf57558a80d4ca21ad6efe90e4e9a7e544e554f83668f457a7b1ef13ba30724e47db378ca72e4de6ae84649a4f8eb378f68eb8d8"
    );
    assert_eq!(ml.view_public_key(), &public);
    let new_view = ZViewKey::generate(&mut TestRng::fixed(45));
    let seed = new_view.to_seed()?;
    let restored = ZViewKey::from_seed(&seed);
    assert_eq!(new_view.public_key(), restored.public_key());
    let rotated = ZAddress::from_ml_dsa_65_public_key(ML_DSA, &restored.public_key(), restored.serial_commitment()?)?;
    assert_ne!(rotated, ml);
    assert_ne!(rotated.identity(), ml.identity());
    assert_eq!(rotated.spend_public_key(), ml.spend_public_key());
    assert!(ZAddress::from_ml_dsa_65_public_key(&ML_DSA[1..], &public, view.serial_commitment()?).is_err());
    assert!(ZAddress::from_p521_public_key(&[2; 66], &public, view.serial_commitment()?).is_err());
    assert!(ZAddress::from_p521_public_key(&[0; 67], &public, view.serial_commitment()?).is_err());
    assert!(ZAddress::from_ml_dsa_65_public_key(ML_DSA, &[0xff; 1184], view.serial_commitment()?).is_err());
    Ok(())
}

#[test]
fn v0_address_wire_and_text() -> Result<()> {
    let view = ZViewKey::from_seed(&[3; 64]);
    let address = ZAddress::from_ml_dsa_65_public_key(ML_DSA, &view.public_key(), view.serial_commitment()?)?;
    let raw = address.to_bytes_le()?;
    assert_eq!(raw.len(), 1346);
    assert_eq!(raw[0], 0);
    assert_eq!(&raw[..65], address.identity().as_bytes());
    assert_eq!(&address.to_string()[..109], &address.identity().to_string()[..109]);
    assert_ne!(address.identity(), TAddress::from_ml_dsa_65_public_key(ML_DSA)?);
    let mut table = snarkvm_console_account::DeliveryKeys::default();
    assert!(table.resolve(address.identity()).is_err());
    assert_eq!(table.insert(address.clone())?, address.identity());
    assert_eq!(table.resolve(address.identity())?, &address);
    assert!(table.resolve(TAddress::from_ml_dsa_65_public_key(ML_DSA)?).is_err());
    assert_eq!(&raw[65..129], address.spend_public_key());
    assert_eq!(raw[129], 1);
    assert_eq!(&raw[130..162], &view.serial_commitment()?);
    assert_eq!(&raw[162..], view.public_key());
    assert_eq!(ZAddress::from_bytes_le(&raw)?, address);
    assert_eq!(bincode::serialize(&address)?, raw);
    assert_eq!(bincode::deserialize::<ZAddress>(&raw)?, address);
    let text = address.to_string();
    assert_eq!(text.len(), 2165);
    assert!(text.starts_with("aleo1"));
    // OpenSSL ML-KEM key generation and an independent Bech32m encoder with the v0 payload.
    assert_eq!(
        hex::encode(Sha256::digest(text.as_bytes())),
        "1a78f0c28933b2f23fe0e9ea7978f58d7a4843f4f37a85e548b1dbf7d0206fd5"
    );
    assert_eq!(text.parse::<ZAddress>()?, address);
    assert_eq!(text.to_ascii_uppercase().parse::<ZAddress>()?, address);
    assert_eq!(serde_json::to_value(&address)?, text);
    assert_eq!(serde_json::from_value::<ZAddress>(serde_json::json!(text))?, address);
    assert!(text.parse::<TAddress>().is_err());
    assert!(text.parse::<Address<MainnetV0>>().is_err());
    assert!(TAddress::from_ml_dsa_65_public_key(ML_DSA)?.to_string().parse::<ZAddress>().is_err());
    let mut framed = raw.clone();
    framed.push(0xaa);
    let mut stream = framed.as_slice();
    assert_eq!(ZAddress::read_le(&mut stream)?, address);
    assert_eq!(stream, [0xaa]);
    for bytes in [&raw[..1345], &framed] {
        assert!(ZAddress::from_bytes_le(bytes).is_err());
        assert!(ZAddress::from_bytes_le_unchecked(bytes).is_err());
    }
    for offset in [0, 1, 65, 129, 130, 162, 1345] {
        let mut malformed = raw.clone();
        malformed[offset] ^= 0xff;
        if offset == 162 {
            malformed[163] = 0xff;
        }
        let invalid = bech32::encode::<LongBech32m>(bech32::Hrp::parse("aleo")?, &malformed)?;
        assert!(invalid.parse::<ZAddress>().is_err());
        assert!(ZAddress::from_bytes_le(&malformed).is_err());
        assert!(bincode::deserialize::<ZAddress>(&malformed).is_err());
    }
    for invalid in [
        text.replacen("aleo", "Aleo", 1),
        text.replacen("aleo1q", "aleo1p", 1),
        text[..2164].to_string(),
        format!("{text}q"),
        bech32::encode::<LongBech32m>(bech32::Hrp::parse("aleot")?, &raw)?,
    ] {
        assert!(invalid.parse::<ZAddress>().is_err());
        assert!(serde_json::from_value::<ZAddress>(serde_json::json!(invalid)).is_err());
    }
    Ok(())
}

#[test]
fn signatures_authenticate_the_encryption_commitment() -> Result<()> {
    use snarkvm_console_account::{IdentitySignature, KemBinding, MlDsa65SigningKey, ZSigningKey};
    let view = ZViewKey::from_seed(&[3; 64]);
    let rotated = ZViewKey::from_seed(&[4; 64]);
    let ml = MlDsa65SigningKey::from_seed(&[5; 32]);
    let ec = P521SigningKey::from_slice(&[7; 65])?;
    for key in [ZSigningKey::MlDsa65(&ml), ZSigningKey::P521(&ec)] {
        let long = key.address(&view)?;
        let signer = long.identity();
        let message = b"program message";
        let sig = IdentitySignature::sign_program(key, long.kem_binding(), message)?;
        assert_eq!(sig.to_string().parse::<IdentitySignature>()?, sig);
        assert!(sig.verify_program(signer, message));
        assert!(!sig.verify_program(signer, b"other"));
        assert!(!sig.verify_program(key.address(&rotated)?.identity(), message));
        assert!(sig.verify_builtin(signer, message).is_err());
        let mut bytes = sig.to_bytes_le()?;
        let offset = if sig.is_ml_dsa_65() { 1953 } else { 68 };
        bytes[offset + 1] ^= 1;
        let changed = IdentitySignature::from_bytes_le(&bytes)?;
        assert!(!changed.verify_program(changed.identity(), message));
        bytes[offset] = 0;
        assert!(IdentitySignature::from_bytes_le(&bytes).is_err());
        let public = IdentitySignature::sign_program(key, KemBinding::NONE, message)?;
        assert_ne!(public.identity(), signer);
        assert!(public.verify_program(public.identity(), message));
    }
    Ok(())
}
