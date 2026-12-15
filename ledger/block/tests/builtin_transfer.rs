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

use snarkvm_console::{
    account::{MlDsa65SigningKey, P521SigningKey, PrivateKey, TAddress, p521_builtin_public_key},
    network::{TestnetV0, prelude::*},
    program::{TRANSACTION_DEPTH, TransactionLeaf},
    types::{Address, Field},
};
use snarkvm_ledger_block::{
    BuiltinAction,
    BuiltinAddress,
    BuiltinBody,
    ConfirmedTransaction,
    SignedBuiltin,
    Transaction,
    Transactions,
};
use snarkvm_synthesizer_program::FinalizeOperation;

use serde_json::{Value, json};

type CurrentNetwork = TestnetV0;
type CurrentField = Field<CurrentNetwork>;
type CurrentTransaction = Transaction<CurrentNetwork>;

const LEGACY_TEST_KEY_SEED: u64 = 3;
const LEGACY_SIGNATURE_RNG_SEED: u64 = 0x416c_656f;
const GOLDEN_RECIPIENT: &str = "aleot1qgq5mdsnknhh0egjlhjg3l4xuufl37ks6glne7kf57659kzewcvhq8ukm5w";

fn hex(bytes: &[u8]) -> String {
    let digits = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|byte| [digits[usize::from(byte >> 4)], digits[usize::from(byte & 0xf)]])
        .map(char::from)
        .collect()
}

fn golden_body() -> Result<(BuiltinBody<CurrentNetwork>, PrivateKey<CurrentNetwork>)> {
    let key = PrivateKey::try_from(CurrentField::from_u64(LEGACY_TEST_KEY_SEED))?;
    let body = BuiltinBody {
        network: 1,
        genesis: CurrentField::from_u64(1).into(),
        state_root: CurrentField::from_u64(2).into(),
        expires_at: 420,
        base_fee: 1_389,
        priority_fee: 7,
        salt: std::array::from_fn(|index| u8::try_from(index).expect("Salt has 32 bytes")),
        signer: BuiltinAddress::Legacy(Address::try_from(&key)?),
        action: BuiltinAction::Transfer {
            recipient: BuiltinAddress::Transparent(GOLDEN_RECIPIENT.parse()?),
            amount: 100_000_000,
        },
    };
    Ok((body, key))
}

#[test]
fn golden_legacy_transfer_in() -> Result<()> {
    let (body, key) = golden_body()?;
    let BuiltinAddress::Legacy(signer) = body.signer else { bail!("Expected a legacy signer") };
    let BuiltinAction::Transfer { recipient: BuiltinAddress::Transparent(recipient), amount } = body.action else {
        bail!("Expected a transfer to a transparent recipient")
    };
    let signer_bytes = signer.to_bytes_le()?;
    let genesis = CurrentField::from_u64(1).to_bytes_le()?;
    let state_root = CurrentField::from_u64(2).to_bytes_le()?;

    let unsigned = [
        &[1, 1, 0][..],
        &genesis,
        &[0],
        recipient.as_bytes(),
        &100_000_000u64.to_le_bytes(),
        &body.salt,
        &state_root,
        &420u32.to_le_bytes(),
        &1_389u64.to_le_bytes(),
        &7u64.to_le_bytes(),
        &[0],
        &signer_bytes,
    ]
    .concat();
    let input = [b"aleo/builtin/v1".as_slice(), &unsigned].concat();
    let signature = key.sign_bytes(&input, &mut TestRng::from_seed(LEGACY_SIGNATURE_RNG_SEED))?;
    let signature_bytes = signature.to_bytes_le()?;
    let intent =
        CurrentNetwork::hash_bhp1024(&[b"aleo/builtin/intent/v1".as_slice(), &unsigned].concat().to_bits_le())?;
    let intent_bytes = intent.to_bytes_le()?;
    let leaf_bytes = [&[3, 0, 0][..], &intent_bytes].concat();
    let leaf_bits = [[3u8, 0, 0].to_bits_le().as_slice(), intent.to_bits_le().as_slice()].concat();
    let root = *CurrentNetwork::merkle_tree_bhp::<TRANSACTION_DEPTH>(&[leaf_bits])?.root();
    let id: <CurrentNetwork as Network>::TransactionID = root.into();
    let id_bytes = root.to_bytes_le()?;
    let authorization = [&[0][..], &signer_bytes, &signature_bytes].concat();
    let wire = [&[1, 3][..], &id_bytes, &unsigned, &authorization].concat();

    let vector = json!({
        "network": "TestnetV0",
        "legacy_test_key_seed": LEGACY_TEST_KEY_SEED,
        "legacy_signature_rng_seed": LEGACY_SIGNATURE_RNG_SEED,
        "signer": signer.to_string(),
        "recipient": recipient.to_string(),
        "genesis": body.genesis.to_string(),
        "state_root": body.state_root.to_string(),
        "expires_at": body.expires_at,
        "amount_microcredits": amount,
        "base_fee_microcredits": body.base_fee,
        "priority_fee_microcredits": body.priority_fee,
        "salt_hex": hex(&body.salt),
        "unsigned_body_hex": hex(&unsigned),
        "legacy_signing_input_hex": hex(&input),
        "legacy_signature_hex": hex(&signature_bytes),
        "intent_field": intent.to_string(),
        "intent_field_hex": hex(&intent_bytes),
        "transaction_leaf_hex": hex(&leaf_bytes),
        "transaction_root": root.to_string(),
        "transaction_id_hex": hex(&id_bytes),
        "transaction_id": id.to_string(),
        "transaction_wire_hex": hex(&wire),
        "transaction_wire_size": wire.len(),
    });
    let expected_vector: Value = serde_json::from_str(include_str!("fixtures/builtin_transfer_in_v1.json"))?;
    assert_eq!(vector, expected_vector, "{}", serde_json::to_string_pretty(&vector)?);

    assert_eq!(body.to_bytes_le()?, unsigned);
    assert_eq!(body.intent_field()?, intent);
    assert_eq!(body.minimum_base_fee()?, 1_389);
    let signed = SignedBuiltin::sign_legacy(body.clone(), &key, &mut TestRng::from_seed(LEGACY_SIGNATURE_RNG_SEED))?;
    let signed_wire = [unsigned, authorization.clone()].concat();
    assert_eq!(signed.to_bytes_le()?, signed_wire);
    assert_eq!(SignedBuiltin::from_bytes_le(&signed_wire)?, signed);
    let transaction = CurrentTransaction::from_builtin(signed)?;
    assert_eq!(transaction.id(), id);
    assert_eq!(transaction.to_root()?, root);
    assert_eq!(transaction.to_bytes_le()?, wire);
    assert_eq!(CurrentTransaction::from_bytes_le(&wire)?, transaction);
    assert_eq!(CurrentTransaction::from_bytes_le_unchecked(&wire)?, transaction);
    assert_eq!(bincode::deserialize::<CurrentTransaction>(&bincode::serialize(&transaction)?)?, transaction);
    let expected_json = json!({
        "type": "builtin",
        "id": id,
        "builtin": {
            "body": {
                "function": "transfer_in",
                "network": 1,
                "genesis": body.genesis,
                "state_root": body.state_root,
                "expires_at": 420,
                "base_fee": 1_389,
                "priority_fee": 7,
                "salt": body.salt,
                "signer": signer.to_string(),
                "recipient": recipient.to_string(),
                "amount": 100_000_000,
            },
            "authorization": authorization,
        },
    });
    assert_eq!(transaction.to_string(), expected_json.to_string());
    assert_eq!(serde_json::from_value::<CurrentTransaction>(expected_json)?, transaction);

    let leaf = transaction.to_leaf(&intent)?;
    assert_eq!(leaf, TransactionLeaf::new_builtin(intent));
    assert_eq!(leaf.to_bytes_le()?, leaf_bytes);
    assert!(CurrentNetwork::verify_merkle_path_bhp(&transaction.to_path(&leaf)?, &root, &leaf.to_bits_le()));
    assert!(
        transaction
            .to_leaf(&CurrentField::zero())
            .expect_err("Built-ins have no transitions")
            .to_string()
            .contains("no execution transitions")
    );
    assert_eq!(transaction.transitions().next_back(), None);
    assert_eq!(transaction.fee_transition(), None);
    assert_eq!(*transaction.fee_amount()?, 1_396);
    let included =
        ConfirmedTransaction::accepted_builtin(0, transaction.clone(), vec![FinalizeOperation::UpdateKeyValue(
            CurrentField::one(),
            CurrentField::one(),
            CurrentField::one(),
        )])?;
    let transactions = Transactions::from(&[included]);
    assert!(CurrentNetwork::verify_merkle_path_bhp(
        &transactions.to_path(id)?,
        &transactions.to_transactions_root()?,
        &id.to_bits_le()
    ));
    assert_eq!(transaction.clone().into_transitions().next(), None);

    let resigned = CurrentTransaction::from_builtin(SignedBuiltin::sign_legacy(
        body,
        &key,
        &mut TestRng::from_seed(LEGACY_SIGNATURE_RNG_SEED + 1),
    )?)?;
    assert_eq!(resigned.id(), id);
    assert_ne!(resigned.to_bytes_le()?, wire);
    Ok(())
}

#[test]
fn confirmed_builtin_receipts_round_trip_at_each_action_limit() -> Result<()> {
    let (mut body, _) = golden_body()?;
    let key = MlDsa65SigningKey::from_seed(&[7; 32]);
    let signer = TAddress::from_ml_dsa_65_public_key(&key.public_key())?;
    let withdrawal = TAddress::from_ml_dsa_65_public_key(&MlDsa65SigningKey::from_seed(&[8; 32]).public_key())?;
    body.signer = BuiltinAddress::Transparent(signer);
    let write = FinalizeOperation::UpdateKeyValue(CurrentField::one(), CurrentField::one(), CurrentField::one());
    for (action, minimum, maximum) in [
        (BuiltinAction::Transfer { recipient: BuiltinAddress::Transparent(withdrawal), amount: 1 }, 1, 3),
        (BuiltinAction::BondValidator { withdrawal, amount: 100_000_000, commission: 0 }, 5, 7),
        (BuiltinAction::BondPublic { validator: withdrawal, withdrawal: signer, amount: 10_000_000_000 }, 4, 6),
        (BuiltinAction::UnbondPublic { staker: signer, amount: 10_000_000_000 }, 4, 10),
        (BuiltinAction::ClaimUnbondPublic { staker: signer }, 3, 4),
        (BuiltinAction::SetValidatorState { is_open: true }, 2, 2),
    ] {
        body.action = action;
        body.base_fee = body.minimum_base_fee()?;
        let tx = CurrentTransaction::from_builtin(SignedBuiltin::sign_ml_dsa_65(body.clone(), &key)?)?;
        for count in [minimum, maximum] {
            let receipt = ConfirmedTransaction::accepted_builtin(0, tx.clone(), vec![write; count])?;
            let bytes = receipt.to_bytes_le()?;
            assert_eq!(ConfirmedTransaction::read_le(&bytes[..])?, receipt);
            assert_eq!(ConfirmedTransaction::read_le_unchecked(&bytes[..])?, receipt);
        }
        assert!(ConfirmedTransaction::accepted_builtin(0, tx.clone(), vec![write; maximum + 1]).is_err());
        assert!(ConfirmedTransaction::accepted_builtin(0, tx.clone(), vec![write; minimum - 1]).is_err());
        let rejected = ConfirmedTransaction::rejected_builtin(0, tx.clone(), vec![write])?;
        assert_eq!(ConfirmedTransaction::read_le(&rejected.to_bytes_le()?[..])?, rejected);
        assert!(ConfirmedTransaction::rejected_builtin(0, tx, vec![write; 2]).is_err());
    }
    Ok(())
}

#[test]
fn transparent_transfers_use_signer_scheme_and_full_wire_fee() -> Result<()> {
    let (mut body, _) = golden_body()?;
    let legacy = body.signer;
    let mut p521_key_bytes = [0; 66];
    p521_key_bytes[65] = 1;
    let p521 = P521SigningKey::from_slice(&p521_key_bytes)?;
    let p521_address = TAddress::from_p521_public_key(&p521_builtin_public_key(&p521))?;
    let ml_dsa = MlDsa65SigningKey::from_seed(&[7; 32]);
    let ml_dsa_address = TAddress::from_ml_dsa_65_public_key(&ml_dsa.public_key())?;

    body.signer = BuiltinAddress::Transparent(p521_address);
    body.action =
        BuiltinAction::Transfer { recipient: BuiltinAddress::Transparent(ml_dsa_address), amount: 100_000_000 };
    body.base_fee = body.minimum_base_fee()?;
    assert!(SignedBuiltin::sign_ml_dsa_65(body.clone(), &ml_dsa).is_err());
    let transfer = SignedBuiltin::sign_p521(body.clone(), &p521)?;
    let transaction = CurrentTransaction::from_builtin(transfer)?;
    let wire = transaction.to_bytes_le()?;
    assert_eq!(wire[69], 1);
    assert_eq!(wire.len(), 429);
    assert_eq!(body.base_fee, 1_429);
    assert_eq!(wire[229], 2);
    assert_eq!(CurrentTransaction::from_bytes_le(&wire)?, transaction);

    body.signer = BuiltinAddress::Transparent(ml_dsa_address);
    body.action = BuiltinAction::Transfer { recipient: legacy, amount: 100_000_000 };
    body.base_fee = body.minimum_base_fee()?;
    assert!(SignedBuiltin::sign_p521(body.clone(), &p521).is_err());
    let transfer_out = SignedBuiltin::sign_ml_dsa_65(body.clone(), &ml_dsa)?;
    let transaction = CurrentTransaction::from_builtin(transfer_out)?;
    let wire = transaction.to_bytes_le()?;
    assert_eq!(wire[69], 2);
    assert_eq!(wire.len(), 5_490);
    assert_eq!(body.base_fee, 7_028);
    assert_eq!(wire[228], 1);
    assert_eq!(CurrentTransaction::from_bytes_le(&wire)?, transaction);
    let json = serde_json::to_value(&transaction)?;
    assert_eq!(json["builtin"]["body"]["function"], "transfer_out");
    assert_eq!(serde_json::from_value::<CurrentTransaction>(json)?, transaction);
    let mut mutated = wire;
    mutated[228] = 2;
    assert!(CurrentTransaction::from_bytes_le(&mutated).is_err());
    Ok(())
}

#[test]
fn bad_builtin_frames_and_tampered_intents_are_rejected() -> Result<()> {
    let (body, key) = golden_body()?;
    let mut rng = TestRng::from_seed(LEGACY_SIGNATURE_RNG_SEED);
    let signed = SignedBuiltin::sign_legacy(body.clone(), &key, &mut rng)?;
    let transaction = CurrentTransaction::from_builtin(signed.clone())?;
    let wire = transaction.to_bytes_le()?;

    let mut bad_id = wire.clone();
    bad_id[2] ^= 1;
    assert!(CurrentTransaction::from_bytes_le(&bad_id).is_err());
    assert!(CurrentTransaction::from_bytes_le_unchecked(&bad_id).is_err());

    let mut bad_signature = wire.clone();
    bad_signature[261] ^= 1;
    assert!(CurrentTransaction::from_bytes_le(&bad_signature).is_err());
    assert!(CurrentTransaction::from_bytes_le_unchecked(&bad_signature).is_err());

    assert!(CurrentTransaction::from_bytes_le(&wire[..wire.len() - 1]).is_err());
    for (offset, byte) in [(1, 4), (34, 2), (35, 0), (69, 8), (195, 2), (228, 1)] {
        let mut bad_wire = wire.clone();
        bad_wire[offset] = byte;
        assert!(CurrentTransaction::from_bytes_le(&bad_wire).is_err(), "Accepted byte {byte} at {offset}");
    }
    let mut bad_claimed_address = wire.clone();
    let other_key = PrivateKey::<CurrentNetwork>::new(&mut rng)?;
    bad_claimed_address[229..261].copy_from_slice(&Address::try_from(&other_key)?.to_bytes_le()?);
    assert!(CurrentTransaction::from_bytes_le(&bad_claimed_address).is_err());
    let mut extra_byte = wire.clone();
    extra_byte.push(0);
    assert!(CurrentTransaction::from_bytes_le(&extra_byte).is_err());
    assert!(CurrentTransaction::from_bytes_le_unchecked(&extra_byte).is_err());
    assert!(bincode::deserialize::<CurrentTransaction>(&bincode::serialize(&extra_byte)?).is_err());
    let mut stream = extra_byte.as_slice();
    assert_eq!(CurrentTransaction::read_le(&mut stream)?, transaction);
    assert_eq!(stream, &[0]);

    let mut tampered = signed;
    tampered.body.priority_fee += 1;
    assert!(tampered.verify().is_err());
    assert!(CurrentTransaction::from_builtin(tampered).is_err());
    let mut invalid_body = body.clone();
    invalid_body.expires_at = 0;
    assert!(SignedBuiltin::sign_legacy(invalid_body, &key, &mut rng).is_err());
    let mut invalid_body = body.clone();
    invalid_body.priority_fee = u64::MAX;
    assert!(SignedBuiltin::sign_legacy(invalid_body, &key, &mut rng).is_err());
    let mut invalid_body = body;
    invalid_body.base_fee = CurrentNetwork::MAX_FEE;
    assert!(SignedBuiltin::sign_legacy(invalid_body, &key, &mut rng).is_err());

    let mut json = serde_json::to_value(&transaction)?;
    json["builtin"]["body"]["function"] = json!("transfer");
    assert!(serde_json::from_value::<CurrentTransaction>(json).is_err());
    let mut json = serde_json::to_value(&transaction)?;
    json["builtin"]["body"]["amount"] = json!(1);
    assert!(serde_json::from_value::<CurrentTransaction>(json).is_err());
    Ok(())
}

#[test]
fn staking_arguments_and_authorization_are_canonical() -> Result<()> {
    let (mut body, legacy) = golden_body()?;
    let legacy_address = body.signer;
    let mut scalar = [0; 66];
    scalar[65] = 1;
    let p521 = P521SigningKey::from_slice(&scalar)?;
    let withdrawal = TAddress::from_p521_public_key(&p521_builtin_public_key(&p521))?;
    let ml_dsa = MlDsa65SigningKey::from_seed(&[7; 32]);
    let validator = TAddress::from_ml_dsa_65_public_key(&ml_dsa.public_key())?;
    let amount = 100_000_000u64;
    let amount_bytes = amount.to_le_bytes();
    let cases = [
        (
            3,
            "bond_validator",
            BuiltinAction::BondValidator { withdrawal, amount, commission: 7 },
            [&withdrawal.as_bytes()[..], &amount_bytes, &[7]].concat(),
            json!({"withdrawal": withdrawal, "amount": amount, "commission": 7}),
        ),
        (
            4,
            "bond_public",
            BuiltinAction::BondPublic { validator, withdrawal, amount },
            [&validator.as_bytes()[..], withdrawal.as_bytes(), &amount_bytes].concat(),
            json!({"validator": validator, "withdrawal": withdrawal, "amount": amount}),
        ),
        (
            5,
            "unbond_public",
            BuiltinAction::UnbondPublic { staker: validator, amount },
            [&validator.as_bytes()[..], &amount_bytes].concat(),
            json!({"staker": validator, "amount": amount}),
        ),
        (
            6,
            "claim_unbond_public",
            BuiltinAction::ClaimUnbondPublic { staker: validator },
            validator.as_bytes().to_vec(),
            json!({"staker": validator}),
        ),
        (
            7,
            "set_validator_state",
            BuiltinAction::SetValidatorState { is_open: false },
            vec![0],
            json!({"is_open": false}),
        ),
        (
            7,
            "set_validator_state",
            BuiltinAction::SetValidatorState { is_open: true },
            vec![1],
            json!({"is_open": true}),
        ),
    ];
    for (tag, name, action, arguments, json_arguments) in cases {
        body.action = action;
        body.signer = legacy_address;
        assert!(SignedBuiltin::sign_legacy(body.clone(), &legacy, &mut TestRng::from_seed(1)).is_err());

        for is_p521 in [false, true] {
            let signer = if is_p521 { withdrawal } else { validator };
            body.signer = BuiltinAddress::Transparent(signer);
            if tag == 3 && is_p521 && CurrentNetwork::CREDITS_T_STAKING_HEIGHT.is_none() {
                assert!(SignedBuiltin::sign_p521(body.clone(), &p521).is_err());
                continue;
            }
            body.base_fee = body.minimum_base_fee()?;
            assert_eq!(body.function_name()?, name);
            let expected_body = [
                &[1, 1, 0][..],
                &body.genesis.to_bytes_le()?,
                &[tag],
                &arguments,
                &body.salt,
                &body.state_root.to_bytes_le()?,
                &420u32.to_le_bytes(),
                &body.base_fee.to_le_bytes(),
                &7u64.to_le_bytes(),
                &[1],
                signer.as_bytes(),
            ]
            .concat();
            assert_eq!(body.to_bytes_le()?, expected_body);
            assert_eq!(BuiltinBody::from_bytes_le(&expected_body)?, body);
            let signed = if is_p521 {
                SignedBuiltin::sign_p521(body.clone(), &p521)?
            } else {
                SignedBuiltin::sign_ml_dsa_65(body.clone(), &ml_dsa)?
            };
            let transaction = CurrentTransaction::from_builtin(signed)?;
            let wire = transaction.to_bytes_le()?;
            assert_eq!(wire.len(), 34 + expected_body.len() + if is_p521 { 200 } else { 5262 });
            let size = u64::try_from(wire.len())?;
            assert_eq!(body.base_fee, 1_000 + if is_p521 { size } else { size * size / 5_000 });
            assert_eq!(&wire[34..34 + expected_body.len()], expected_body);
            assert_eq!(CurrentTransaction::from_bytes_le(&wire)?, transaction);
            let json = serde_json::to_value(&transaction)?;
            assert_eq!(json["builtin"]["body"]["function"], name);
            for (key, expected) in json_arguments.as_object().ok_or_else(|| anyhow!("Expected an argument object"))? {
                assert_eq!(&json["builtin"]["body"][key], expected);
            }
            assert_eq!(serde_json::from_value::<CurrentTransaction>(json.clone())?, transaction);
            let mut extra_argument = json;
            extra_argument["builtin"]["body"]["recipient"] = Value::Null;
            assert!(serde_json::from_value::<CurrentTransaction>(extra_argument).is_err());
        }
    }
    Ok(())
}

#[test]
fn staking_rejects_duplicate_arguments_and_noncanonical_booleans() -> Result<()> {
    let (mut body, _) = golden_body()?;
    let key = MlDsa65SigningKey::from_seed(&[7; 32]);
    body.signer = BuiltinAddress::Transparent(TAddress::from_ml_dsa_65_public_key(&key.public_key())?);
    body.action = BuiltinAction::SetValidatorState { is_open: true };
    body.base_fee = body.minimum_base_fee()?;
    let mut invalid = body.to_bytes_le()?;
    invalid[36] = 2;
    assert!(BuiltinBody::<CurrentNetwork>::from_bytes_le(&invalid).is_err());

    let transaction = CurrentTransaction::from_builtin(SignedBuiltin::sign_ml_dsa_65(body, &key)?)?;
    let json = transaction.to_string();
    for replacement in
        [r#""is_open":false,"is_open":true"#, r#""is_open":1"#, r#""is_open":true,"amount":0"#, r#""unexpected":true"#]
    {
        let invalid = json.replacen(r#""is_open":true"#, replacement, 1);
        assert_ne!(invalid, json);
        assert!(serde_json::from_str::<CurrentTransaction>(&invalid).is_err());
    }
    let mut invalid = serde_json::to_value(&transaction)?;
    invalid["builtin"]["ignored"] = Value::Null;
    assert!(serde_json::from_value::<CurrentTransaction>(invalid).is_err());
    let mut invalid = serde_json::to_value(&transaction)?;
    invalid["ignored"] = Value::Null;
    assert!(serde_json::from_value::<CurrentTransaction>(invalid).is_err());
    Ok(())
}
