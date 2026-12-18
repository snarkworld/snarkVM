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
    MlDsa65SigningKey,
    P521SigningKey,
    Result,
    TAddress,
    ToBytes,
    bech32,
    p521_builtin_public_key,
    sign_ml_dsa_65_builtin_call,
    sign_p521_builtin_call,
};
use snarkvm_console_network::MainnetV0;

const PUBLIC_KEY: &[u8; 1952] = include_bytes!("fixtures/ml-dsa-65-case-26.pk");
const ADDRESS: &str = "aleo1q95me3zykv46z2nnvhvzsdgve94cvga8x0e6kcsxfmvqrpzkf37sfttyfjq7mnkcy3ztyatl77288j5smh9l33c3k6jp62z9fuhdhcxrgeav7v";

#[test]
fn nist_keygen_group_2_case_26() -> Result<()> {
    let seed = <[u8; 32]>::try_from(hex::decode("89FA68C4FB91EF4B99881FEEC9C101B9B58387D20AC49067FCD0948EE63ABDF7")?)
        .map_err(|_| snarkvm_console_account::anyhow!("Invalid NIST seed length"))?;
    let key = MlDsa65SigningKey::from_seed(&seed);
    assert_eq!(&key.public_key(), PUBLIC_KEY);
    let address = TAddress::from_ml_dsa_65_public_key(PUBLIC_KEY)?;
    assert_eq!(address.to_string(), ADDRESS);
    assert_eq!(
        hex::encode(address.as_bytes()),
        concat!(
            "0169bcc444b32ba12a7365d828350cc96b8623a733f3ab62064ed80184564c7d04",
            "ad644c81edced82444b2757ff79473ca90ddcbf8c711b6a41d28454f2edbe0c3",
        )
    );
    assert_eq!(ADDRESS.parse::<TAddress>()?, address);
    assert_eq!(ADDRESS.to_ascii_uppercase().parse::<TAddress>()?.to_string(), ADDRESS);
    assert!(ADDRESS.parse::<Address<MainnetV0>>().is_err());
    assert!("aleo1wvgwnqvy46qq0zemj0k6sfp3zv0mp77rw97khvwuhac05yuwscxqmfyhwf".parse::<TAddress>().is_err());
    assert!(TAddress::from_ml_dsa_65_public_key(&PUBLIC_KEY[..1951]).is_err());
    assert!(TAddress::from_ml_dsa_65_public_key(&[0; 1953]).is_err());
    Ok(())
}

#[test]
fn ml_dsa_65_builtin_call_authorization() -> Result<()> {
    let key = MlDsa65SigningKey::from_seed(&[42; 32]);
    let public_key = key.public_key();
    let address = TAddress::from_ml_dsa_65_public_key(&public_key)?;
    let body = b"t-address ML-DSA-65 account fixture 0";
    let signature = sign_ml_dsa_65_builtin_call(&key, body)?;
    // SHA-256 of the deterministic signature from @noble/post-quantum 0.8.0 with the built-in-call context.
    assert_eq!(
        hex::encode(Sha256::digest(signature)),
        "fe930cab2bbbc9b03d7c2e5080144df4d86189e620db4f1498f368510bec6cbe"
    );
    address.verify_ml_dsa_65_builtin_call(&public_key, body, &signature)?;

    let other_key = MlDsa65SigningKey::from_seed(&[43; 32]).public_key();
    let other_address = TAddress::from_ml_dsa_65_public_key(&other_key)?;
    assert!(other_address.verify_ml_dsa_65_builtin_call(&public_key, body, &signature).is_err());
    assert!(address.verify_ml_dsa_65_builtin_call(&other_key, body, &signature).is_err());
    assert!(address.verify_ml_dsa_65_builtin_call(&public_key, b"another body", &signature).is_err());
    assert!(address.verify_ml_dsa_65_builtin_call(&public_key[1..], body, &signature).is_err());
    assert!(address.verify_ml_dsa_65_builtin_call(&public_key, body, &signature[1..]).is_err());

    let mut malformed = signature;
    malformed[3308] = u8::MAX;
    assert!(address.verify_ml_dsa_65_builtin_call(&public_key, body, &malformed).is_err());

    let mut extended = signature.to_vec();
    extended.push(0);
    assert!(address.verify_ml_dsa_65_builtin_call(&public_key, body, &extended).is_err());

    let p521_address: TAddress = P521_ADDRESS.parse()?;
    assert!(p521_address.verify_ml_dsa_65_builtin_call(&public_key, body, &signature).is_err());
    Ok(())
}

#[test]
fn standalone_bytes_and_framed_reads() -> Result<()> {
    let address: TAddress = ADDRESS.parse()?;
    let raw = address.to_bytes_le()?;
    assert_eq!(raw.len(), 65);
    assert_eq!(raw[0], 1);
    assert_eq!(TAddress::from_bytes_le(&raw)?, address);
    assert!(TAddress::from_bytes_le(&raw[..64]).is_err());
    let mut framed = raw.clone();
    framed.push(0xa5);
    assert!(TAddress::from_bytes_le(&framed).is_err());
    let mut stream = framed.as_slice();
    assert_eq!(TAddress::read_le(&mut stream)?, address);
    assert_eq!(stream, [0xa5]);
    let mut reserved_scheme = raw;
    reserved_scheme[0] = 0x03;
    assert!(TAddress::from_bytes_le(&reserved_scheme).is_err());
    Ok(())
}

#[test]
fn invalid_text_is_rejected() -> Result<()> {
    let bytes = ADDRESS.parse::<TAddress>()?.to_bytes_le()?;
    let hrp = bech32::Hrp::parse("aleo")?;
    let mut reserved_scheme = bytes.clone();
    reserved_scheme[0] = 0x03;
    for invalid in [
        "aleot1q9d0xeneuar4fmugelgq6q4064amnnv8wr4qfychepjlx0xvchrn6m0tjrx".to_owned(),
        ADDRESS.replacen('q', "Q", 1),
        format!("{}q", &ADDRESS[..ADDRESS.len() - 1]),
        bech32::encode::<bech32::Bech32>(hrp, &bytes)?,
        bech32::encode::<bech32::Bech32m>(bech32::Hrp::parse("aleoz")?, &bytes)?,
        bech32::encode::<bech32::Bech32m>(hrp, &bytes[..64])?,
        bech32::encode::<bech32::Bech32m>(hrp, &reserved_scheme)?,
    ] {
        assert!(invalid.parse::<TAddress>().is_err(), "{invalid}");
    }
    Ok(())
}

#[test]
fn serde_uses_the_canonical_text_and_fixed_binary_forms() -> Result<()> {
    let address: TAddress = ADDRESS.parse()?;
    assert_eq!(serde_json::to_value(address)?, ADDRESS);
    assert_eq!(serde_json::from_value::<TAddress>(serde_json::json!(ADDRESS))?, address);
    assert_eq!(bincode::serialize(&address)?, address.to_bytes_le()?);
    assert_eq!(bincode::deserialize::<TAddress>(&address.to_bytes_le()?)?, address);
    Ok(())
}

// The public point is the SEC 2 P-521 generator. The RFC 6979 signature was
// generated with noble-curves and independently verified with OpenSSL.
const P521_KEY_HEX: &str = "0200c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66";
const P521_ADDRESS: &str = "aleo1qf00cwmhv4un4ans295zus4q28v67galvpljt7tg3j8trswz94n5j6ywuggjaw3nu7hhuztwk7qetaz3ldsygqy3ag8j2vcttl05mect554c87";
const CALL_BODY: &[u8] = b"t-address P-521 account fixture 0";
const P521_SIG_HEX: &str = concat!(
    "0077ffa8d3b30f74697aa9e5f091344f37170ea27bf1b18fc0fb9e3ecf54ef654595f3c16176b03a2f51d7296b8af539287bd18e37fd70bec9ea8a5386eca9c51fab",
    "009126609f3652577308ed28c75d065e6c3751d6f422b9f46e62a1613e5ce1ebab7158c2f26734203122f5262ce2c87cc0905044b6106d71fcb01f6d304b695f8602",
);

#[test]
fn p521_interoperability() -> Result<()> {
    let public_key = hex::decode(P521_KEY_HEX)?;
    let address = TAddress::from_p521_public_key(&public_key)?;
    assert_eq!(
        hex::encode(address.as_bytes()),
        concat!(
            "025efc3b7765793af67051682e42a051d9af23bf607f25f9688c8eb1c1c22d6749",
            "688ee2112eba33e7af7e096eb78195f451fb60440091ea0f25330b5fdf4de70b",
        )
    );
    assert_eq!(address.to_string(), P521_ADDRESS);
    assert_eq!(P521_ADDRESS.parse::<TAddress>()?, address);
    assert_eq!(TAddress::from_bytes_le(address.as_bytes())?, address);
    assert_eq!(serde_json::from_value::<TAddress>(serde_json::json!(P521_ADDRESS))?, address);
    assert_eq!(bincode::serialize(&address)?, address.as_bytes().as_slice());

    let mut scalar = [0u8; 66];
    scalar[65] = 1;
    let key = P521SigningKey::from_slice(&scalar)?;
    assert_eq!(p521_builtin_public_key(&key).as_slice(), public_key);
    let signed = sign_p521_builtin_call(&key, CALL_BODY)?;
    assert_eq!(hex::encode(signed), P521_SIG_HEX);
    address.verify_p521_builtin_call(&public_key, CALL_BODY, &signed)?;
    Ok(())
}

#[test]
fn p521_requires_canonical_compressed_points() -> Result<()> {
    let public_key = hex::decode(P521_KEY_HEX)?;
    let mut out_of_field = [0xff; 67];
    out_of_field[0] = 2;
    // x = 3 is in the base field but has no point on P-521.
    let mut off_curve = [0; 67];
    off_curve[0] = 2;
    off_curve[66] = 3;
    let mut bad_prefix = public_key.clone();
    bad_prefix[0] = 4;
    assert!(TAddress::from_p521_public_key(&public_key[..66]).is_err());
    assert!(TAddress::from_p521_public_key(&bad_prefix).is_err());
    assert!(TAddress::from_p521_public_key(&out_of_field).is_err());
    assert!(TAddress::from_p521_public_key(&off_curve).is_err());
    assert!(TAddress::from_p521_public_key(&[0]).is_err());
    let key = p521::ecdsa::VerifyingKey::from_sec1_bytes(&public_key)?;
    assert!(TAddress::from_p521_public_key(key.to_sec1_point(false).as_bytes()).is_err());
    Ok(())
}

#[test]
fn p521_signature_binds_address_scheme_and_call() -> Result<()> {
    let public_key = hex::decode(P521_KEY_HEX)?;
    let signature = hex::decode(P521_SIG_HEX)?;
    let address = P521_ADDRESS.parse::<TAddress>()?;
    let mut other_key = public_key.clone();
    other_key[0] ^= 1;
    let other_address = TAddress::from_p521_public_key(&other_key)?;
    assert_ne!(address, other_address);
    assert!(other_address.verify_p521_builtin_call(&public_key, CALL_BODY, &signature).is_err());
    assert!(address.verify_p521_builtin_call(&other_key, CALL_BODY, &signature).is_err());
    assert!(address.verify_p521_builtin_call(&public_key, b"different body", &signature).is_err());
    let mut wrong_scheme = *address.as_bytes();
    wrong_scheme[0] = 1;
    assert!(TAddress::try_from(wrong_scheme)?.verify_p521_builtin_call(&public_key, CALL_BODY, &signature).is_err());

    let unprefixed_sig = hex::decode(concat!(
        "006bb0722cd44e6a07693f798b2ace5a4f02889d2fa7a6636175a3c3c72058fbc841be46268975a22ac8acb85fa6dfe520e645575f69ae73343ea5ff384a6cc17481",
        "006dcbaa6531ccad229321690917d033d729b1314e3dc85f148867581c064865b4278b1d37808d4f82ee4c60a639c8995c7cf8226323c2f1b0295011491f3da815d4",
    ))?;
    assert!(address.verify_p521_builtin_call(&public_key, CALL_BODY, &unprefixed_sig).is_err());
    Ok(())
}

#[test]
fn p521_rejects_high_s_and_malformed_signatures() -> Result<()> {
    let public_key = hex::decode(P521_KEY_HEX)?;
    let signature = hex::decode(P521_SIG_HEX)?;
    let address = P521_ADDRESS.parse::<TAddress>()?;
    let mut high_s = signature.clone();
    high_s[66..].copy_from_slice(&hex::decode("016ed99f60c9ada88cf712d738a2f9a193c8ae290bdd460b919d5e9ec1a31e145488f8c3951c8b0f65488aa5d4662e8ce53feb7113a81c2a4afe9c0286d327d8de07")?);
    let der = p521::ecdsa::Signature::from_slice(&signature)?.to_der();
    let mut trailing = signature.clone();
    trailing.push(0);
    for malformed in [high_s.as_slice(), &signature[..131], &trailing, &[0; 132], &[0xff; 132], der.as_bytes()] {
        assert!(address.verify_p521_builtin_call(&public_key, CALL_BODY, malformed).is_err());
    }
    Ok(())
}

#[test]
fn shared_prefix_wallet_addresses() -> Result<()> {
    use snarkvm_console_account::{PaymentAddress, ZAddress};
    type Destination = PaymentAddress<MainnetV0>;
    let legacy = "aleo1wvgwnqvy46qq0zemj0k6sfp3zv0mp77rw97khvwuhac05yuwscxqmfyhwf";
    let short = TAddress::from_ml_dsa_65_public_key(PUBLIC_KEY)?;
    let long = ZAddress::new(short, [0x11; 1184])?;
    let text = long.to_string();
    for (encoded, length) in [(legacy.to_string(), 63), (short.to_string(), 115), (text.clone(), 2010)] {
        assert_eq!(encoded.len(), length);
        assert!(encoded.starts_with("aleo1"));
        let destination = encoded.parse::<Destination>()?;
        assert_eq!(destination.to_string(), encoded);
        assert_eq!(destination.private_destination().is_ok(), length == 2010);
        assert_eq!(destination.signing_identity(), (length != 63).then_some(short));
    }
    assert_eq!(text.parse::<ZAddress>()?, long);
    assert_eq!(&text[2003..], "gf0qluw");
    // A valid Bech32m checksum over nonzero trailing padding.
    let padded = format!("{}f5e52pu", &text[..2003]);
    bech32::primitives::decode::CheckedHrpstring::new::<snarkvm_console_account::LongBech32m>(&padded)?;
    assert!(padded.parse::<Destination>().is_err());
    assert_eq!(text.parse::<Destination>()?.private_destination()?, &long);
    assert_eq!(long.to_bytes_le()?.len(), 1249);
    assert_eq!(ZAddress::from_bytes_le(&long.to_bytes_le()?)?, long);
    assert_eq!(bincode::serialize(&long)?, long.to_bytes_le()?);
    assert_eq!(bincode::deserialize::<ZAddress>(&long.to_bytes_le()?)?, long);
    assert_eq!(serde_json::from_str::<ZAddress>(&serde_json::to_string(&long)?)?, long);
    assert!(text[..115].parse::<Destination>().is_err());
    assert!(text.parse::<TAddress>().is_err());
    assert!(text.parse::<Address<MainnetV0>>().is_err());
    assert!(text[..2009].parse::<Destination>().is_err());
    assert!(text.replacen('q', "Q", 1).parse::<Destination>().is_err());
    assert!(text.replacen('q', "p", 1).parse::<Destination>().is_err());
    let mut bytes = long.to_bytes_le()?;
    bytes.push(0);
    assert!(ZAddress::from_bytes_le(&bytes).is_err());
    bytes[0] = 3;
    assert!(ZAddress::from_bytes_le(&bytes[..1249]).is_err());
    assert!(ZAddress::new(short, [0xff; 1184]).is_err());
    let mut boundary = [0; 1184];
    boundary[1149..1152].copy_from_slice(&[0, 0x0d, 0xd0]);
    boundary[1152..].fill(0xff);
    assert_eq!(ZAddress::new(short, boundary)?.encryption_key(), &boundary);
    for (index, mask) in [(1149, 1), (1150, 0x10)] {
        let mut malformed = boundary;
        malformed[index] |= mask;
        assert!(ZAddress::new(short, malformed).is_err());
    }
    Ok(())
}

#[test]
fn directory_binding_authenticates_the_complete_destination() -> Result<()> {
    use snarkvm_console_account::{Field, ZAddress};
    let genesis = Field::<MainnetV0>::from_u64(23).into();
    let maya = MlDsa65SigningKey::from_seed(&[14; 32]);
    let other = MlDsa65SigningKey::from_seed(&[15; 32]);
    let owner = TAddress::from_ml_dsa_65_public_key(&maya.public_key())?;
    let old = ZAddress::new(owner, [0x11; 1184])?;
    let rotated = ZAddress::new(owner, [0x22; 1184])?;
    let signature = old.sign_binding::<MainnetV0>(genesis, 1, &maya)?;
    old.verify_binding::<MainnetV0>(genesis, 1, owner, &maya.public_key(), &signature)?;
    assert!(old.sign_binding::<MainnetV0>(genesis, 1, &other).is_err());
    assert!(rotated.verify_binding::<MainnetV0>(genesis, 1, owner, &maya.public_key(), &signature).is_err());
    assert!(old.verify_binding::<MainnetV0>(genesis, 2, owner, &maya.public_key(), &signature).is_err());
    assert!(old.verify_binding::<MainnetV0>(Default::default(), 1, owner, &maya.public_key(), &signature).is_err());
    assert!(old.verify_binding::<MainnetV0>(genesis, 1, ADDRESS.parse()?, &maya.public_key(), &signature).is_err());
    Ok(())
}
