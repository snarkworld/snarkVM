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
const GOLDEN_RECIPIENT: &str = "aleo1qf00cwmhv4un4ans295zus4q28v67galvpljt7tg3j8trswz94n5j6ywuggjaw3nu7hhuztwk7qetaz3ldsygqy3ag8j2vcttl05mect554c87";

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
        base_fee: 1_421,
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
        &1_421u64.to_le_bytes(),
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
    assert_eq!(body.minimum_base_fee()?, 1_421);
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
                "base_fee": 1_421,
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
    assert_eq!(*transaction.fee_amount()?, 1_428);
    let write = FinalizeOperation::UpdateKeyValue(CurrentField::one(), CurrentField::one(), CurrentField::one());
    let included = ConfirmedTransaction::accepted_builtin(0, transaction.clone(), vec![write])?;
    let receipt_wire = [&[4, 0, 0, 0, 0][..], &wire, &[1, 0], &write.to_bytes_le()?].concat();
    assert_eq!(included.to_bytes_le()?, receipt_wire);
    assert_eq!(ConfirmedTransaction::read_le(&receipt_wire[..])?, included);
    let receipt_json = json!({
        "status": "accepted",
        "type": "builtin",
        "index": 0,
        "transaction": transaction,
        "finalize": [write],
    });
    assert_eq!(included.to_string(), receipt_json.to_string());
    assert_eq!(serde_json::from_value::<ConfirmedTransaction<CurrentNetwork>>(receipt_json)?, included);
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
    assert_eq!(wire.len(), 493);
    assert_eq!(body.base_fee, 1_493);
    assert_eq!(wire[293], 2);
    assert_eq!(CurrentTransaction::from_bytes_le(&wire)?, transaction);

    body.signer = BuiltinAddress::Transparent(ml_dsa_address);
    body.action = BuiltinAction::Transfer { recipient: legacy, amount: 100_000_000 };
    body.base_fee = body.minimum_base_fee()?;
    assert!(SignedBuiltin::sign_p521(body.clone(), &p521).is_err());
    let transfer_out = SignedBuiltin::sign_ml_dsa_65(body.clone(), &ml_dsa)?;
    let transaction = CurrentTransaction::from_builtin(transfer_out)?;
    let wire = transaction.to_bytes_le()?;
    assert_eq!(wire[69], 2);
    assert_eq!(wire.len(), 5_522);
    assert_eq!(body.base_fee, 7_098);
    assert_eq!(wire[260], 1);
    assert_eq!(CurrentTransaction::from_bytes_le(&wire)?, transaction);
    let json = serde_json::to_value(&transaction)?;
    assert_eq!(json["builtin"]["body"]["function"], "transfer_out");
    assert_eq!(serde_json::from_value::<CurrentTransaction>(json)?, transaction);
    let mut mutated = wire;
    mutated[260] = 2;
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
    bad_signature[293] ^= 1;
    assert!(CurrentTransaction::from_bytes_le(&bad_signature).is_err());
    assert!(CurrentTransaction::from_bytes_le_unchecked(&bad_signature).is_err());

    assert!(CurrentTransaction::from_bytes_le(&wire[..wire.len() - 1]).is_err());
    for (offset, byte) in [(1, 4), (34, 2), (35, 0), (69, 11), (227, 2), (260, 1)] {
        let mut bad_wire = wire.clone();
        bad_wire[offset] = byte;
        assert!(CurrentTransaction::from_bytes_le(&bad_wire).is_err(), "Accepted byte {byte} at {offset}");
    }
    let mut bad_claimed_address = wire.clone();
    let other_key = PrivateKey::<CurrentNetwork>::new(&mut rng)?;
    bad_claimed_address[261..293].copy_from_slice(&Address::try_from(&other_key)?.to_bytes_le()?);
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

#[test]
fn legacy_delegation_encoding_and_signer_directions() -> Result<()> {
    let (mut body, legacy_key) = golden_body()?;
    let BuiltinAddress::Legacy(legacy) = body.signer else { bail!("Expected a legacy signer") };
    let mut scalar = [0; 66];
    scalar[65] = 1;
    let p521 = P521SigningKey::from_slice(&scalar)?;
    let p521_address = TAddress::from_p521_public_key(&p521_builtin_public_key(&p521))?;
    let ml_dsa = MlDsa65SigningKey::from_seed(&[7; 32]);
    let validator = TAddress::from_ml_dsa_65_public_key(&ml_dsa.public_key())?;
    let amount = 100_000_000u64;
    let legacy_bytes = legacy.to_bytes_le()?;
    let amount_bytes = amount.to_le_bytes();

    for (tag, name, action, arguments, json_arguments) in [
        (
            8,
            "bond_legacy",
            BuiltinAction::BondLegacy { validator, withdrawal: BuiltinAddress::Legacy(legacy), amount },
            [validator.as_bytes().as_slice(), &[0], &legacy_bytes, &amount_bytes].concat(),
            json!({ "validator": validator, "withdrawal": legacy, "amount": amount }),
        ),
        (
            8,
            "bond_legacy",
            BuiltinAction::BondLegacy { validator, withdrawal: BuiltinAddress::Transparent(p521_address), amount },
            [validator.as_bytes().as_slice(), &[1], p521_address.as_bytes(), &amount_bytes].concat(),
            json!({ "validator": validator, "withdrawal": p521_address, "amount": amount }),
        ),
        (
            9,
            "unbond_legacy",
            BuiltinAction::UnbondLegacy { staker: legacy, amount },
            [legacy_bytes.as_slice(), &amount_bytes].concat(),
            json!({ "staker": legacy, "amount": amount }),
        ),
        (
            10,
            "claim_legacy",
            BuiltinAction::ClaimLegacy { staker: legacy },
            legacy_bytes.clone(),
            json!({ "staker": legacy }),
        ),
    ] {
        body.action = action;
        for (signer, signer_kind, signer_bytes, auth_size) in [
            (BuiltinAddress::Legacy(legacy), 0, legacy_bytes.as_slice(), 161),
            (BuiltinAddress::Transparent(p521_address), 1, p521_address.as_bytes(), 200),
            (BuiltinAddress::Transparent(validator), 1, validator.as_bytes(), 5262),
        ] {
            body.signer = signer;
            let sign = |body| match signer {
                BuiltinAddress::Legacy(_) => SignedBuiltin::sign_legacy(body, &legacy_key, &mut TestRng::from_seed(1)),
                BuiltinAddress::Transparent(address) if address.is_p521() => SignedBuiltin::sign_p521(body, &p521),
                BuiltinAddress::Transparent(_) => SignedBuiltin::sign_ml_dsa_65(body, &ml_dsa),
            };
            let body_len = 121 + arguments.len() + signer_bytes.len();
            let wire_len = 34 + body_len + auth_size;
            let size = u64::try_from(wire_len)?;
            body.base_fee = 1_000
                + if size <= CurrentNetwork::EXECUTION_STORAGE_PENALTY_THRESHOLD {
                    size
                } else {
                    size * size / CurrentNetwork::EXECUTION_STORAGE_FEE_SCALING_FACTOR
                };
            let expected_body = [
                &[1, 1, 0][..],
                &body.genesis.to_bytes_le()?,
                &[tag],
                &arguments,
                &body.salt,
                &body.state_root.to_bytes_le()?,
                &body.expires_at.to_le_bytes(),
                &body.base_fee.to_le_bytes(),
                &body.priority_fee.to_le_bytes(),
                &[signer_kind],
                signer_bytes,
            ]
            .concat();
            let enabled = CurrentNetwork::CREDITS_T_LEGACY_DELEGATION_HEIGHT.is_some();
            if !enabled || (tag == 8 && signer_kind == 1) {
                assert!(body.function_name().is_err());
                assert!(body.to_bytes_le().is_err());
                assert!(sign(body.clone()).is_err());
                assert!(BuiltinBody::<CurrentNetwork>::from_bytes_le(&expected_body).is_err());
                let signer = match signer {
                    BuiltinAddress::Legacy(address) => address.to_string(),
                    BuiltinAddress::Transparent(address) => address.to_string(),
                };
                let mut json_body = json!({
                    "function": name,
                    "network": body.network,
                    "genesis": body.genesis,
                    "state_root": body.state_root,
                    "expires_at": body.expires_at,
                    "base_fee": body.base_fee,
                    "priority_fee": body.priority_fee,
                    "salt": body.salt,
                    "signer": signer,
                });
                let fields = json_arguments.as_object().ok_or_else(|| anyhow!("Expected argument object"))?;
                for (field, value) in fields {
                    json_body[field] = value.clone();
                }
                let id: <CurrentNetwork as Network>::TransactionID = CurrentField::zero().into();
                let json = json!({
                    "type": "builtin",
                    "id": id,
                    "builtin": { "body": json_body, "authorization": [] },
                });
                let error = serde_json::from_value::<CurrentTransaction>(json)
                    .expect_err("The parser must reject the action before checking authorization");
                let expected = if enabled { "requires a legacy bond signer" } else { "disabled on this network" };
                assert!(error.to_string().contains(expected));
                continue;
            }

            assert_eq!(body.function_name()?, name);
            assert_eq!(body.to_bytes_le()?, expected_body);
            assert_eq!(body.minimum_base_fee()?, body.base_fee);
            assert_eq!(BuiltinBody::from_bytes_le(&expected_body)?, body);
            let mut extra_body_byte = expected_body.clone();
            extra_body_byte.push(0);
            assert!(BuiltinBody::<CurrentNetwork>::from_bytes_le_unchecked(&extra_body_byte).is_err());
            let transaction = CurrentTransaction::from_builtin(sign(body.clone())?)?;
            let wire = transaction.to_bytes_le()?;
            assert_eq!(wire.len(), wire_len);
            assert_eq!(wire[69], tag);
            assert_eq!(&wire[34..34 + body_len], expected_body);
            assert_eq!(CurrentTransaction::from_bytes_le(&wire)?, transaction);
            assert_eq!(CurrentTransaction::from_bytes_le_unchecked(&wire)?, transaction);
            assert_eq!(bincode::deserialize::<CurrentTransaction>(&bincode::serialize(&transaction)?)?, transaction);
            assert!(CurrentTransaction::from_bytes_le(&wire[..wire.len() - 1]).is_err());
            assert!(CurrentTransaction::from_bytes_le_unchecked(&[wire.as_slice(), &[0]].concat()).is_err());

            let json = serde_json::to_value(&transaction)?;
            assert_eq!(json["builtin"]["body"]["function"], name);
            for (field, expected) in json_arguments.as_object().ok_or_else(|| anyhow!("Expected argument object"))? {
                assert_eq!(&json["builtin"]["body"][field], expected);
            }
            assert_eq!(serde_json::from_value::<CurrentTransaction>(json.clone())?, transaction);
            let mut invalid = json.clone();
            invalid["builtin"]["body"]["recipient"] = Value::Null;
            assert!(serde_json::from_value::<CurrentTransaction>(invalid).is_err());
            let mut invalid = json.clone();
            let address_field = if tag == 8 { "validator" } else { "staker" };
            let wrong_address = if tag == 8 { legacy.to_string() } else { validator.to_string() };
            invalid["builtin"]["body"][address_field] = json!(wrong_address);
            assert!(serde_json::from_value::<CurrentTransaction>(invalid).is_err());
            let mut invalid = json;
            let uppercase = invalid["builtin"]["body"][address_field]
                .as_str()
                .ok_or_else(|| anyhow!("Expected address"))?
                .to_uppercase();
            invalid["builtin"]["body"][address_field] = json!(uppercase);
            assert!(serde_json::from_value::<CurrentTransaction>(invalid).is_err());

            let json = transaction.to_string();
            let duplicate = json.replacen(r#""network":1"#, r#""network":1,"network":1"#, 1);
            assert_ne!(duplicate, json);
            assert!(serde_json::from_str::<CurrentTransaction>(&duplicate).is_err());
        }
    }
    Ok(())
}

#[test]
fn legacy_delegation_destination_is_typed_and_bound_to_the_intent() -> Result<()> {
    if CurrentNetwork::CREDITS_T_LEGACY_DELEGATION_HEIGHT.is_none() {
        return Ok(());
    }

    let (mut body, key) = golden_body()?;
    let BuiltinAddress::Legacy(signer) = body.signer else { bail!("Expected a legacy signer") };
    let validator: TAddress = GOLDEN_RECIPIENT.parse()?;
    let transparent = BuiltinAddress::Transparent(validator);
    let legacy = BuiltinAddress::Legacy(signer);
    body.action = BuiltinAction::BondLegacy { validator, withdrawal: legacy, amount: 123 };
    let sign = |body| SignedBuiltin::sign_legacy(body, &key, &mut TestRng::from_seed(1));
    let mut signed = sign(body.clone())?;
    let original = CurrentTransaction::from_builtin(signed.clone())?;
    let original_body = body.to_bytes_le()?;
    assert_eq!(original_body[101], 0);
    let mut invalid_kind = original_body;
    invalid_kind[101] = 2;
    assert!(BuiltinBody::<CurrentNetwork>::from_bytes_le(&invalid_kind).is_err());

    signed.body.action = BuiltinAction::BondLegacy { validator, withdrawal: transparent, amount: 123 };
    assert_eq!(signed.body.to_bytes_le()?[101], 1);
    assert_ne!(signed.body.intent_field()?, body.intent_field()?);
    assert!(signed.verify().is_err());
    let other = CurrentTransaction::from_builtin(sign(signed.body.clone())?)?;
    assert_ne!(other.id(), original.id());

    let mut invalid = serde_json::to_value(&original)?;
    invalid["builtin"]["body"]["withdrawal"] = json!(validator);
    assert!(serde_json::from_value::<CurrentTransaction>(invalid).is_err());
    let mut invalid = serde_json::to_value(&other)?;
    invalid["builtin"]["body"]["withdrawal"] = json!(validator.to_string().to_uppercase());
    assert!(serde_json::from_value::<CurrentTransaction>(invalid).is_err());

    let unbond = BuiltinAction::UnbondLegacy { staker: signer, amount: 123 };
    let claim = BuiltinAction::ClaimLegacy { staker: signer };
    body.action = unbond;
    let mut signed = sign(body.clone())?;
    signed.body.action = claim;
    assert!(signed.verify().is_err());
    signed.body.action = BuiltinAction::UnbondLegacy { staker: signer, amount: 124 };
    assert!(signed.verify().is_err());
    let other_staker = Address::try_from(&PrivateKey::try_from(CurrentField::from_u64(4))?)?;
    signed.body.action = BuiltinAction::UnbondLegacy { staker: other_staker, amount: 123 };
    assert!(signed.verify().is_err());
    body.action = claim;
    let mut signed = sign(body)?;
    signed.body.action = BuiltinAction::ClaimLegacy { staker: other_staker };
    assert!(signed.verify().is_err());
    Ok(())
}

#[test]
fn legacy_delegation_receipts_enforce_action_limits() -> Result<()> {
    if CurrentNetwork::CREDITS_T_LEGACY_DELEGATION_HEIGHT.is_none() {
        return Ok(());
    }

    let (mut body, key) = golden_body()?;
    let BuiltinAddress::Legacy(staker) = body.signer else { bail!("Expected a legacy signer") };
    let validator = GOLDEN_RECIPIENT.parse()?;
    let write = FinalizeOperation::UpdateKeyValue(CurrentField::one(), CurrentField::one(), CurrentField::one());
    for (action, minimum, maximum) in [
        (BuiltinAction::BondLegacy { validator, withdrawal: body.signer, amount: 1 }, 4, 6),
        (BuiltinAction::UnbondLegacy { staker, amount: 1 }, 4, 10),
        (BuiltinAction::ClaimLegacy { staker }, 3, 4),
    ] {
        body.action = action;
        let signed = SignedBuiltin::sign_legacy(body.clone(), &key, &mut TestRng::from_seed(1))?;
        let tx = CurrentTransaction::from_builtin(signed)?;
        let tx_bytes = tx.to_bytes_le()?;
        for count in [minimum, maximum] {
            let receipt = ConfirmedTransaction::accepted_builtin(7, tx.clone(), vec![write; count])?;
            let bytes = receipt.to_bytes_le()?;
            let count_bytes = u16::try_from(count)?.to_le_bytes();
            assert_eq!(&bytes[..5], &[4, 7, 0, 0, 0]);
            assert_eq!(&bytes[5..5 + tx_bytes.len()], tx_bytes);
            assert_eq!(&bytes[5 + tx_bytes.len()..7 + tx_bytes.len()], &count_bytes);
            assert_eq!(ConfirmedTransaction::read_le(bytes.as_slice())?, receipt);
            assert_eq!(ConfirmedTransaction::read_le_unchecked(bytes.as_slice())?, receipt);
            assert_eq!(
                bincode::deserialize::<ConfirmedTransaction<CurrentNetwork>>(&bincode::serialize(&receipt)?)?,
                receipt
            );
            let extra_byte = [bytes.as_slice(), &[0]].concat();
            assert!(ConfirmedTransaction::<CurrentNetwork>::from_bytes_le(&extra_byte).is_err());
            assert!(ConfirmedTransaction::<CurrentNetwork>::from_bytes_le_unchecked(&extra_byte).is_err());
            assert!(
                bincode::deserialize::<ConfirmedTransaction<CurrentNetwork>>(&bincode::serialize(&extra_byte)?)
                    .is_err()
            );
            let mut stream = extra_byte.as_slice();
            assert_eq!(ConfirmedTransaction::read_le(&mut stream)?, receipt);
            assert_eq!(stream, &[0]);
            let json = receipt.to_string();
            assert_eq!(serde_json::from_str::<ConfirmedTransaction<CurrentNetwork>>(&json)?, receipt);
            let duplicate = json.replacen(r#""network":1"#, r#""network":1,"network":1"#, 1);
            assert_ne!(duplicate, json);
            assert!(serde_json::from_str::<ConfirmedTransaction<CurrentNetwork>>(&duplicate).is_err());
            let mut invalid = serde_json::to_value(&receipt)?;
            invalid["rejected"] = Value::Null;
            assert!(serde_json::from_value::<ConfirmedTransaction<CurrentNetwork>>(invalid).is_err());
        }
        for count in [minimum - 1, maximum + 1] {
            assert!(ConfirmedTransaction::accepted_builtin(7, tx.clone(), vec![write; count]).is_err());
            let invalid = ConfirmedTransaction::AcceptedBuiltin(7, tx.clone(), vec![write; count]);
            let bytes = invalid.to_bytes_le()?;
            assert!(ConfirmedTransaction::<CurrentNetwork>::read_le(bytes.as_slice()).is_err());
            assert!(ConfirmedTransaction::<CurrentNetwork>::read_le_unchecked(bytes.as_slice()).is_err());
            if count > maximum {
                let error = ConfirmedTransaction::<CurrentNetwork>::read_le(&bytes[..7 + tx_bytes.len()])
                    .expect_err("The count must be rejected before reading any finalize operations");
                assert!(error.to_string().contains("Too many confirmed transaction finalize operations"));
            }
            assert!(serde_json::from_str::<ConfirmedTransaction<CurrentNetwork>>(&invalid.to_string()).is_err());
        }
        let rejected = ConfirmedTransaction::rejected_builtin(7, tx.clone(), vec![write])?;
        let bytes = rejected.to_bytes_le()?;
        assert_eq!(bytes[0], 5);
        assert_eq!(ConfirmedTransaction::read_le(bytes.as_slice())?, rejected);
        assert_eq!(ConfirmedTransaction::read_le_unchecked(bytes.as_slice())?, rejected);
        assert_eq!(serde_json::from_str::<ConfirmedTransaction<CurrentNetwork>>(&rejected.to_string())?, rejected);
        for count in [0, 2] {
            assert!(ConfirmedTransaction::rejected_builtin(7, tx.clone(), vec![write; count]).is_err());
            let invalid = ConfirmedTransaction::RejectedBuiltin(7, tx.clone(), vec![write; count]);
            let bytes = invalid.to_bytes_le()?;
            assert!(ConfirmedTransaction::<CurrentNetwork>::read_le(bytes.as_slice()).is_err());
            assert!(ConfirmedTransaction::<CurrentNetwork>::read_le_unchecked(bytes.as_slice()).is_err());
        }
    }
    Ok(())
}

#[test]
fn long_destination_has_one_canonical_public_intent() -> Result<()> {
    use snarkvm_console::account::ZAddress;
    let (expected, key) = golden_body()?;
    let short: TAddress = GOLDEN_RECIPIENT.parse()?;
    let long = ZAddress::new(short, [0x11; 1184])?.to_string();
    let mut body = expected.clone();
    body.action = BuiltinAction::Transfer { recipient: long.parse()?, amount: 100_000_000 };
    assert_eq!(body, expected);
    assert_eq!(body.to_bytes_le()?, expected.to_bytes_le()?);
    assert_eq!(body.intent_field()?, expected.intent_field()?);
    assert_eq!(body.minimum_base_fee()?, expected.minimum_base_fee()?);
    let signed = SignedBuiltin::sign_legacy(body, &key, &mut TestRng::from_seed(LEGACY_SIGNATURE_RNG_SEED))?;
    let tx = CurrentTransaction::from_builtin(signed)?;
    let mut json = serde_json::to_value(&tx)?;
    assert_eq!(json["builtin"]["body"]["recipient"], GOLDEN_RECIPIENT);
    json["builtin"]["body"]["recipient"] = json!(long);
    assert!(serde_json::from_value::<CurrentTransaction>(json).is_err());
    Ok(())
}

#[test]
fn legacy_record_exit_is_separate_from_alias_registration() -> Result<()> {
    use snarkvm_console::{
        account::{AliasRegistration, AliasRegistry},
        program::{Plaintext, ProgramID, Record},
    };
    type Credits = Record<CurrentNetwork, Plaintext<CurrentNetwork>>;
    let (body, maya) = golden_body()?;
    let owner = Address::try_from(&maya)?;
    let replacement = MlDsa65SigningKey::from_seed(&[34; 32]);
    let record = |amount: u64| -> Result<Credits> {
        format!("{{ owner: {owner}.private, microcredits: {amount}u64.private, _nonce: 0group.public }}").parse()
    };
    let commitment =
        |opening: &Credits| opening.to_commitment(&ProgramID::credits(), &"credits".parse()?, &CurrentField::zero());
    let original = record(10_000_000)?;
    let expected = commitment(&original)?;
    let mut aliases = AliasRegistry::<CurrentNetwork>::new(body.genesis)?;
    aliases.register(&AliasRegistration::sign(body.genesis, &maya, &replacement, &mut TestRng::fixed(9))?)?;
    assert_eq!(**original.owner(), owner);
    assert_eq!(commitment(&original)?, expected);
    let serial = Credits::serial_number(maya, expected)?;
    let mut spent = std::collections::HashSet::new();
    let mut exit = |open: bool, key: PrivateKey<CurrentNetwork>, opening: &Credits| -> Result<bool> {
        if !open || Address::try_from(&key)? != **opening.owner() || commitment(opening)? != expected {
            return Ok(false);
        }
        Ok(spent.insert(Credits::serial_number(key, expected)?))
    };
    assert!(!exit(true, maya, &record(11_000_000)?)?);
    assert!(!exit(true, PrivateKey::new(&mut TestRng::fixed(45))?, &original)?);
    assert!(!exit(false, maya, &original)?);
    assert!(exit(true, maya, &original)?);
    assert!(!exit(true, maya, &original)?);
    assert!(spent.contains(&serial));
    Ok(())
}

#[test]
fn upgrades_keep_the_callee_and_change_who_can_act() -> Result<()> {
    use snarkvm_console::{
        account::{AliasRegistration, AliasRegistry},
        program::{ProgramID, ProgramOwner},
    };
    let (body, maya) = golden_body()?;
    let mut rng = TestRng::fixed(91);
    let old = Address::try_from(&maya)?;
    let new = MlDsa65SigningKey::from_seed(&[8; 32]);
    let identity = TAddress::from_ml_dsa_65_public_key(&new.public_key())?;
    let callee = "maya.aleo".parse::<ProgramID<CurrentNetwork>>()?.to_address()?;
    let caller = "caller.aleo".parse::<ProgramID<CurrentNetwork>>()?.to_address()?;
    let deployment = CurrentField::from_u64(71);
    let next = CurrentField::from_u64(72);
    let original = ProgramOwner::new(&maya, deployment, &mut rng)?;
    assert!(original.verify(deployment));
    let upgrade =
        [b"upgrade".as_slice(), &callee.to_bytes_le()?, &deployment.to_bytes_le()?, &next.to_bytes_le()?].concat();
    let transfer = [
        b"transfer-owner".as_slice(),
        &body.genesis.to_bytes_le()?,
        &callee.to_bytes_le()?,
        &deployment.to_bytes_le()?,
        identity.as_bytes(),
    ]
    .concat();
    let assignment = maya.sign_bytes(&transfer, &mut rng)?;
    let former = ProgramOwner::new(&maya, next, &mut rng)?;
    for keep_identifier in [false, true] {
        let mut registry = AliasRegistry::<CurrentNetwork>::new(body.genesis)?;
        let mut owner = BuiltinAddress::Legacy(original.address());
        let mut programs = std::collections::HashMap::from([(callee, deployment)]);
        let references = std::collections::HashMap::from([(caller, callee)]);
        if keep_identifier {
            registry.register(&AliasRegistration::sign(body.genesis, &maya, &new, &mut rng)?)?;
        } else {
            assert!(registry.allows_legacy(old) && assignment.verify_bytes(&old, &transfer));
            assert!(!assignment.verify_bytes(&old, &upgrade));
            owner = BuiltinAddress::Transparent(identity);
        }
        let legacy_allowed =
            owner == BuiltinAddress::Legacy(former.address()) && registry.allows_legacy(former.address());
        assert!(!(legacy_allowed && former.verify(next)));
        registry.close();
        match owner {
            BuiltinAddress::Legacy(address) => {
                let proof = registry.prove(address, &new, &upgrade)?;
                assert!(registry.authorize(address, &transfer, &proof).is_err());
                registry.authorize(address, &upgrade, &proof)?;
            }
            BuiltinAddress::Transparent(address) => {
                let signature = new.sign_owner_action::<CurrentNetwork>(body.genesis, &upgrade)?;
                let verify = |intent| {
                    address.verify_owner_action::<CurrentNetwork>(body.genesis, &new.public_key(), intent, &signature)
                };
                assert!(verify(&transfer).is_err());
                verify(&upgrade)?;
            }
        }
        assert_eq!(programs.insert(callee, next), Some(deployment));
        assert_eq!(programs[&references[&caller]], next);
    }
    Ok(())
}

#[test]
fn program_alias_signatures_bind_program_chain_and_deployment() -> Result<()> {
    use snarkvm_console::program::{ProgramID, ProgramOwner};
    if CurrentNetwork::CREDITS_T_ACTIVATION_HEIGHT.is_none() {
        return Ok(());
    }
    let (body, legacy) = golden_body()?;
    let program = "maya.aleo".parse::<ProgramID<CurrentNetwork>>()?;
    let key = MlDsa65SigningKey::from_seed(&[36; 32]);
    let other = MlDsa65SigningKey::from_seed(&[37; 32]);
    let id = CurrentField::from_u64(7);
    let next = CurrentField::from_u64(8);
    let owner = ProgramOwner::pair(&legacy, &key, body.genesis, program, id, &mut TestRng::fixed(17))?;
    assert_eq!(owner.address(), Address::try_from(&legacy)?);
    assert_eq!(owner.alias_signer()?, Some(TAddress::from_ml_dsa_65_public_key(&key.public_key())?));
    assert!(owner.verify(id));
    assert!(!owner.verify(next));
    assert!(owner.authorize_upgrade(&other, next).is_err());
    let upgraded = owner.authorize_upgrade(&key, next)?;
    assert!(upgraded.verify(next));
    assert!(!upgraded.verify(id));
    assert_eq!(upgraded, ProgramOwner::from_bytes_le(&upgraded.to_bytes_le()?)?);
    assert_eq!(upgraded, upgraded.to_string().parse::<ProgramOwner<CurrentNetwork>>()?);
    let mut wrong = serde_json::to_value(&upgraded)?;
    wrong["program"] = "other.aleo".into();
    assert!(!serde_json::from_value::<ProgramOwner<CurrentNetwork>>(wrong)?.verify(next));
    let mut wrong = serde_json::to_value(&upgraded)?;
    wrong["genesis"] = serde_json::to_value(<CurrentNetwork as Network>::BlockHash::rand(&mut TestRng::fixed(90)))?;
    assert!(!serde_json::from_value::<ProgramOwner<CurrentNetwork>>(wrong)?.verify(next));
    let mut bytes = upgraded.to_bytes_le()?;
    bytes.pop();
    assert!(ProgramOwner::<CurrentNetwork>::from_bytes_le(&bytes).is_err());
    Ok(())
}

#[test]
fn alias_dual_authorization_and_membership() -> Result<()> {
    use snarkvm_console::account::AliasRegistry;
    use snarkvm_synthesizer_snark::AliasStatement;
    let rng = &mut TestRng::fixed(521);
    let (mut body, old) = golden_body()?;
    let owner = Address::try_from(&old)?;
    let new = MlDsa65SigningKey::generate(rng);
    let replacement = TAddress::from_ml_dsa_65_public_key(&new.public_key())?;
    body.action = BuiltinAction::RegisterAlias { replacement };
    if CurrentNetwork::CREDITS_ALIAS_FREEZE_HEIGHT.is_none() {
        assert!(body.to_bytes_le().is_err());
        return Ok(());
    }
    assert!(SignedBuiltin::sign_legacy(body.clone(), &old, rng).is_err());
    assert!(SignedBuiltin::register_alias(body.clone(), &PrivateKey::new(rng)?, &new, rng).is_err());
    assert!(SignedBuiltin::register_alias(body.clone(), &old, &MlDsa65SigningKey::generate(rng), rng).is_err());
    let signed = SignedBuiltin::register_alias(body.clone(), &old, &new, rng)?;
    let bytes = signed.to_bytes_le()?;
    assert_eq!(bytes[35], 11);
    assert_eq!(SignedBuiltin::from_bytes_le(&bytes)?, signed);
    for offset in [body.to_bytes_le()?.len() + 1, bytes.len() - 1] {
        let mut bad = bytes.clone();
        bad[offset] ^= 1;
        assert!(SignedBuiltin::<CurrentNetwork>::from_bytes_le(&bad).is_err());
    }
    let other = Address::try_from(&PrivateKey::new(rng)?)?;
    let leaves = [other, owner]
        .map(|a| AliasRegistry::<CurrentNetwork>::leaf(body.genesis, a, replacement))
        .into_iter()
        .collect::<Result<Vec<_>>>()?;
    let tree = CurrentNetwork::merkle_tree_psd::<32>(&leaves)?;
    let root = *tree.root();
    body.action =
        BuiltinAction::TransferAlias { replacement, root, recipient: BuiltinAddress::Legacy(other), amount: 212 };
    assert!(SignedBuiltin::transfer_alias(body.clone(), &new, &tree.prove(0, &leaves[0])?, rng).is_err());
    let path = tree.prove(1, &leaves[1])?;
    let signed = SignedBuiltin::transfer_alias(body.clone(), &new, &path, rng)?;
    let mut bytes = signed.to_bytes_le()?;
    assert_eq!(bytes[35], 12);
    assert_eq!(SignedBuiltin::from_bytes_le(&bytes)?, signed);
    let proof_start = bytes.len() - AliasStatement::<CurrentNetwork>::proof_size()?;
    let proof = snarkvm_synthesizer_snark::Proof::<CurrentNetwork>::from_bytes_le(&bytes[proof_start..])?;
    let mut statement = AliasStatement {
        root,
        leaf: leaves[1].clone().try_into().map_err(|_| anyhow!("Alias leaf length"))?,
        intent: body.intent_field()?,
    };
    statement.verify(&proof)?;
    statement.intent += CurrentField::one();
    assert!(statement.verify(&proof).is_err());
    statement.intent = body.intent_field()?;
    statement.root += CurrentField::one();
    assert!(statement.verify(&proof).is_err());
    statement.root = root;
    statement.leaf[0] += CurrentField::one();
    assert!(statement.verify(&proof).is_err());
    bytes[proof_start + 1] = 255;
    assert!(SignedBuiltin::<CurrentNetwork>::from_bytes_le(&bytes).is_err());
    let tx = CurrentTransaction::from_builtin(signed)?;
    let json = serde_json::to_value(&tx)?;
    assert_eq!(serde_json::from_value::<CurrentTransaction>(json.clone())?, tx);
    let mut bad = json;
    bad["builtin"]["body"]["extra"] = json!(1);
    assert!(serde_json::from_value::<CurrentTransaction>(bad).is_err());
    Ok(())
}
