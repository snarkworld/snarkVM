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
    Address,
    Field,
    MlDsa65SigningKey,
    P521SigningKey,
    PrivateKey,
    Signature,
    ValidatorIdentity,
    ValidatorSignature,
    ValidatorSigningContext,
    ValidatorSigningKey,
};
use snarkvm_console_network::{MainnetV0, TestnetV0, prelude::*};

type N = TestnetV0;

fn p521_key(scalar: u8) -> Result<Box<P521SigningKey>> {
    let mut key = [0; 66];
    key[65] = scalar;
    Ok(Box::new(P521SigningKey::from_slice(&key)?))
}

#[test]
fn legacy_uses_the_existing_field_and_peer_binding_messages() -> Result<()> {
    let key = PrivateKey::<N>::try_from(Field::from_u64(7))?;
    let signer = ValidatorSigningKey::Legacy(key);
    let identity = ValidatorIdentity::Legacy(Address::try_from(&key)?);
    assert_eq!(signer.identity()?, identity);
    let genesis = Field::<N>::from_u64(17).into();
    let batch_id = Field::from_u64(19);
    let committee_id = Field::from_u64(23);
    let author =
        ValidatorSigningContext::BatchAuthor { genesis, committee_id, round: 33, batch_id, batch_preimage: b"header" };
    let endorsement = ValidatorSigningContext::BatchEndorsement {
        genesis,
        committee_id,
        round: 33,
        batch_id,
        batch_preimage: b"header",
    };
    let expected = key.sign(&[batch_id], &mut TestRng::fixed(2))?;
    for role in [author, endorsement] {
        let signature = signer.sign(&role, &mut TestRng::fixed(2))?;
        assert_eq!(signature.as_legacy(), Some(&expected));
        signature.verify_for(&identity, &role)?;
        assert_eq!(signature.to_bytes_le()?, [&[0][..], expected.to_bytes_le()?.as_slice()].concat());
    }

    let binding = b"authenticated peer transcript";
    let peer = ValidatorSigningContext::PeerAuth { genesis, binding };
    let signature = signer.sign(&peer, &mut TestRng::fixed(3))?;
    assert_eq!(signature.as_legacy(), Some(&key.sign_bytes(binding, &mut TestRng::fixed(3))?));
    signature.verify_for(&identity, &peer)?;
    assert!(
        signature.verify(&ValidatorSigningContext::PeerAuth { genesis, binding: b"different transcript" }).is_err()
    );
    Ok(())
}

#[test]
fn transparent_signatures_bind_role_key_chain_and_the_full_unsigned_batch() -> Result<()> {
    use ValidatorSigningContext::{BatchAuthor, BatchEndorsement, PeerAuth};
    let genesis = Field::<N>::from_u64(42).into();
    let other_genesis = Field::<N>::from_u64(43).into();
    let committee_id = Field::from_u64(47);
    let round = 30;
    let batch_id = Field::from_u64(49);
    let batch_preimage = b"author,round,timestamp,committee,transmissions,parents";
    let author = BatchAuthor { genesis, committee_id, round, batch_id, batch_preimage };
    let endorsement = BatchEndorsement { genesis, committee_id, round, batch_id, batch_preimage };
    let binding = b"transport transcript";
    let peer = PeerAuth { genesis, binding };
    let p521 = ValidatorSigningKey::<N>::P521(p521_key(1)?);
    let ml_dsa = ValidatorSigningKey::MlDsa65(Box::new(MlDsa65SigningKey::from_seed(&[73; 32])));
    let mismatched_p521 = ValidatorSigningKey::<N>::P521(p521_key(2)?).identity()?;
    let mismatched_ml_dsa =
        ValidatorSigningKey::<N>::MlDsa65(Box::new(MlDsa65SigningKey::from_seed(&[74; 32]))).identity()?;
    let rng = &mut TestRng::fixed(40);
    if N::CREDITS_T_STAKING_HEIGHT.is_none() {
        assert!(p521.sign(&author, rng).is_err());
        assert!(ml_dsa.sign(&peer, rng).is_err());
        assert!(ValidatorSignature::<N>::from_bytes_le(&[1]).unwrap_err().to_string().contains("require dev-network"));
        assert!(
            ValidatorSignature::<N>::from_bytes_le_unchecked(&[2])
                .unwrap_err()
                .to_string()
                .contains("require dev-network")
        );
        return Ok(());
    }

    for (signer, wrong_key, tag, size) in [(p521, mismatched_p521, 2, 200), (ml_dsa, mismatched_ml_dsa, 1, 5262)] {
        let identity = signer.identity()?;
        let author_sig = signer.sign(&author, rng)?;
        let endorsement_sig = signer.sign(&endorsement, rng)?;
        let peer_sig = signer.sign(&peer, rng)?;
        for (signature, context) in [(&author_sig, &author), (&endorsement_sig, &endorsement), (&peer_sig, &peer)] {
            signature.verify_for(&identity, context)?;
            assert!(signature.verify_for(&wrong_key, context).is_err());
            assert!(signature.verify_for(&ValidatorIdentity::Legacy(identity.committee_address()?), context).is_err());
            assert_eq!(signature.verify(context)?, identity);
            let bytes = signature.to_bytes_le()?;
            assert_eq!((bytes[0], bytes.len()), (tag, size));
            assert_eq!(&ValidatorSignature::<N>::from_bytes_le(&bytes)?, signature);
            assert!(ValidatorSignature::<N>::from_bytes_le(&bytes[..bytes.len() - 1]).is_err());
            assert!(ValidatorSignature::<N>::from_bytes_le_unchecked(&[bytes.as_slice(), &[0]].concat()).is_err());
        }
        assert!(author_sig.verify(&endorsement).is_err());
        assert!(endorsement_sig.verify(&author).is_err());
        assert!(peer_sig.verify(&author).is_err());
        assert!(author_sig.verify(&peer).is_err());
        let mut substituted = author_sig.to_bytes_le()?;
        // The first public-key byte is the SEC1 point parity or the first ML-DSA matrix seed byte.
        substituted[1] ^= 1;
        let substituted = ValidatorSignature::<N>::from_bytes_le(&substituted)?;
        assert_ne!(substituted.identity()?, identity);
        assert!(substituted.verify(&author).is_err());

        for tampered in [
            BatchAuthor { genesis: other_genesis, committee_id, round, batch_id, batch_preimage },
            BatchAuthor { genesis, committee_id: Field::from_u64(53), round, batch_id, batch_preimage },
            BatchAuthor { genesis, committee_id, round: round + 1, batch_id, batch_preimage },
            BatchAuthor { genesis, committee_id, round, batch_id: Field::from_u64(59), batch_preimage },
            BatchAuthor {
                genesis,
                committee_id,
                round,
                batch_id,
                batch_preimage: b"changed unsigned body and same batch ID",
            },
            BatchAuthor { genesis, committee_id, round, batch_id, batch_preimage: b"" },
        ] {
            assert!(author_sig.verify(&tampered).is_err());
        }
        assert!(peer_sig.verify(&PeerAuth { genesis: other_genesis, binding }).is_err());
        assert!(peer_sig.verify(&PeerAuth { genesis, binding: b"different transport transcript" }).is_err());

        let other_network_sig = ValidatorSignature::<MainnetV0>::from_bytes_le(&author_sig.to_bytes_le()?)?;
        let same_fields = ValidatorSigningContext::BatchAuthor {
            genesis: Field::<MainnetV0>::from_u64(42).into(),
            committee_id: Field::from_u64(47),
            round,
            batch_id: Field::from_u64(49),
            batch_preimage,
        };
        assert!(other_network_sig.verify(&same_fields).is_err());
    }
    Ok(())
}

#[test]
fn transparent_validator_envelopes_reject_noncanonical_encodings() -> Result<()> {
    if N::CREDITS_T_STAKING_HEIGHT.is_none() {
        return Ok(());
    }
    let peer: ValidatorSigningContext<'_, N> =
        ValidatorSigningContext::PeerAuth { genesis: Field::<N>::from_u64(61).into(), binding: b"transcript" };
    let rng = &mut TestRng::fixed(41);
    let p521 = ValidatorSigningKey::P521(p521_key(1)?).sign(&peer, rng)?;
    let mut bytes = p521.to_bytes_le()?;
    bytes[1] = 4;
    assert!(ValidatorSignature::<N>::from_bytes_le(&bytes).is_err());
    let mut bytes = p521.to_bytes_le()?;
    bytes[68..].fill(0);
    assert!(ValidatorSignature::<N>::from_bytes_le_unchecked(&bytes).is_err());
    let mut bytes = p521.to_bytes_le()?;
    let high_s = hex::decode(
        "016ed99f60c9ada88cf712d738a2f9a193c8ae290bdd460b919d5e9ec1a31e145488f8c3951c8b0f65488aa5d4662e8ce53feb7113a81c2a4afe9c0286d327d8de07",
    )?;
    bytes[134..].copy_from_slice(&high_s);
    assert!(ValidatorSignature::<N>::from_bytes_le(&bytes).unwrap_err().to_string().contains("low-s"));

    let ml_dsa = ValidatorSigningKey::MlDsa65(Box::new(MlDsa65SigningKey::from_seed(&[75; 32]))).sign(&peer, rng)?;
    let mut bytes = ml_dsa.to_bytes_le()?;
    *bytes.last_mut().unwrap() = u8::MAX;
    assert!(ValidatorSignature::<N>::from_bytes_le(&bytes).is_err());
    assert!(ValidatorSignature::<N>::from_bytes_le(&[3]).is_err());
    // A valid Schnorr authorization cannot be decoded as a transparent one.
    let legacy = PrivateKey::<N>::try_from(Field::from_u64(63))?.sign(&[Field::one()], rng)?;
    let mut bytes = legacy.to_bytes_le()?;
    assert_eq!(legacy, Signature::<N>::from_bytes_le(&bytes)?);
    bytes.insert(0, 2);
    assert!(ValidatorSignature::<N>::from_bytes_le(&bytes).is_err());
    Ok(())
}
