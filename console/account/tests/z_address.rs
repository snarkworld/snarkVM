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
    let ml = ZAddress::from_ml_dsa_65_public_key(ML_DSA, &public)?;
    let mut one = [0; 66];
    one[65] = 1;
    let key = P521SigningKey::from_slice(&one)?;
    let p521 = ZAddress::from_p521_public_key(&p521_builtin_public_key(&key), &public)?;
    // Independent BLAKE2b-512 vectors for ACVP case 26 and the SEC 2 generator.
    assert_eq!(
        hex::encode(ml.spend_public_key()),
        "c4205cbbcd58d932dd862c3b0f715feb392cfb3921c195f1042c65efc0942616684eb471d5cbf892eb384ee1643d111eb25409b63b2e78bdc519935bac0529ab"
    );
    assert_eq!(
        hex::encode(p521.spend_public_key()),
        "86a864ed91ac2534250129187c2fa02959a91fd8490a9f1c273d2e4f821176f4e24b2b1a6b5bd934454ec30daf8aea87cfe896d577a0c39584d10e28bf650689"
    );
    assert_eq!(ml.view_public_key(), &public);
    let new_view = ZViewKey::generate(&mut TestRng::fixed(45));
    let seed = new_view.to_seed()?;
    let restored = ZViewKey::from_seed(&seed);
    assert_eq!(new_view.public_key(), restored.public_key());
    let rotated = ZAddress::from_ml_dsa_65_public_key(ML_DSA, &restored.public_key())?;
    assert_ne!(rotated, ml);
    assert_eq!(rotated.spend_public_key(), ml.spend_public_key());
    assert!(ZAddress::from_ml_dsa_65_public_key(&ML_DSA[1..], &public).is_err());
    assert!(ZAddress::from_p521_public_key(&[2; 66], &public).is_err());
    assert!(ZAddress::from_p521_public_key(&[0; 67], &public).is_err());
    assert!(ZAddress::from_ml_dsa_65_public_key(ML_DSA, &[0xff; 1184]).is_err());
    Ok(())
}

#[test]
fn v0_address_wire_and_text() -> Result<()> {
    let view = ZViewKey::from_seed(&[3; 64]);
    let address = ZAddress::from_ml_dsa_65_public_key(ML_DSA, &view.public_key())?;
    let raw = address.to_bytes_le()?;
    assert_eq!(raw.len(), 1250);
    assert_eq!(raw[0], 0);
    assert_eq!(&raw[1..65], address.spend_public_key());
    assert_eq!(raw[65], 0);
    assert_eq!(&raw[66..], view.public_key());
    assert_eq!(ZAddress::from_bytes_le(&raw)?, address);
    assert_eq!(bincode::serialize(&address)?, raw);
    assert_eq!(bincode::deserialize::<ZAddress>(&raw)?, address);
    let text = address.to_string();
    assert_eq!(text.len(), 2012);
    assert!(text.starts_with("aleoz1"));
    // OpenSSL ML-KEM key generation and an independent Bech32m encoder with the v0 payload.
    assert_eq!(
        hex::encode(Sha256::digest(text.as_bytes())),
        "3fc49257534e0c1c3fd258acd50d8a6dfde62d2fa6f92f3a911a92ed9b4d5839"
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
    for bytes in [&raw[..1249], &framed] {
        assert!(ZAddress::from_bytes_le(bytes).is_err());
        assert!(ZAddress::from_bytes_le_unchecked(bytes).is_err());
    }
    for offset in [0, 65, 66] {
        let mut malformed = raw.clone();
        malformed[offset] = 0xff;
        if offset == 66 {
            malformed[67] = 0xff;
        }
        let invalid = bech32::encode::<LongBech32m>(bech32::Hrp::parse("aleoz")?, &malformed)?;
        assert!(invalid.parse::<ZAddress>().is_err());
        assert!(ZAddress::from_bytes_le(&malformed).is_err());
        assert!(bincode::deserialize::<ZAddress>(&malformed).is_err());
    }
    for invalid in [
        text.replacen("aleoz", "AleoZ", 1),
        text.replacen("aleoz1q", "aleoz1p", 1),
        text[..2011].to_string(),
        format!("{text}q"),
        bech32::encode::<LongBech32m>(bech32::Hrp::parse("aleot")?, &raw)?,
    ] {
        assert!(invalid.parse::<ZAddress>().is_err());
        assert!(serde_json::from_value::<ZAddress>(serde_json::json!(invalid)).is_err());
    }
    Ok(())
}
