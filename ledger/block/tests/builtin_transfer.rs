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
    BuiltinScheme,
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
const GOLDEN_RECIPIENT: &str = "aleo1qpyp8ntg4a6zxtgv3pyfmf7cj052trnwyqtasz8w4j2wscs78pr0p96mglpdx93kxguf6ea69f9mdg4sz96qzqkax93nduyclvejhs5v2rs0vg";

fn hex(bytes: &[u8]) -> String {
    let digits = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|byte| [digits[usize::from(byte >> 4)], digits[usize::from(byte & 0xf)]])
        .map(char::from)
        .collect()
}

/// Returns the minimum base fee: one microcredit per wire byte, the finalize cost of the `credits.aleo` function with the
/// same state changes, and the discounted cost of the finalize opcode for the signer's scheme.
fn expected_base_fee(
    function: &str,
    signer: BuiltinAddress<CurrentNetwork>,
    body_len: usize,
    wire_len: usize,
) -> Result<u64> {
    let finalize_cost = match function {
        "transfer_in" | "transfer" | "transfer_out" => {
            if CurrentNetwork::CREDITS_T_ACTIVATION_HEIGHT.is_some() {
                1_596
            } else {
                1_305
            }
        }
        "bond_validator" => {
            if CurrentNetwork::CREDITS_T_ACTIVATION_HEIGHT.is_some() {
                5_943
            } else {
                4_702
            }
        }
        "bond_public" | "bond_legacy" => {
            if CurrentNetwork::CREDITS_T_ACTIVATION_HEIGHT.is_some() {
                5_211
            } else {
                4_102
            }
        }
        "unbond_public" | "unbond_legacy" => {
            if CurrentNetwork::CREDITS_T_ACTIVATION_HEIGHT.is_some() {
                11_245
            } else {
                9_397
            }
        }
        "claim_unbond_public" | "claim_legacy" => {
            if CurrentNetwork::CREDITS_T_ACTIVATION_HEIGHT.is_some() {
                1_920
            } else {
                1_735
            }
        }
        "set_validator_state" => {
            if CurrentNetwork::CREDITS_T_ACTIVATION_HEIGHT.is_some() {
                859
            } else {
                714
            }
        }
        _ => bail!("Unknown built-in function '{function}'"),
    };
    let message_len = u64::try_from(b"aleo/builtin/v1".len() + body_len)?;
    let signature_cost = match signer {
        BuiltinAddress::Legacy(_) => 40_000 + 75 * message_len,
        BuiltinAddress::Transparent(_) if wire_len - body_len == 34 + 5295 => 115_000 + 30 * message_len,
        BuiltinAddress::Transparent(_) => 540_000 + 30 * message_len,
    } / 25;
    Ok(u64::try_from(wire_len)? + finalize_cost + signature_cost)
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
    assert_eq!(
        (
            body.storage_cost(BuiltinScheme::Legacy)?,
            body.finalize_cost()?,
            body.signature_cost(BuiltinScheme::Legacy)?,
            body.minimum_base_fee()?
        ),
        if CurrentNetwork::CREDITS_T_ACTIVATION_HEIGHT.is_some() {
            (421, 1_596, 2_323, 4_340)
        } else {
            (421, 1_305, 2_323, 4_049)
        }
    );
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
    assert_eq!(wire.len(), 526);
    assert_eq!(
        (
            body.storage_cost(BuiltinScheme::P521)?,
            body.finalize_cost()?,
            body.signature_cost(BuiltinScheme::P521)?,
            body.base_fee
        ),
        if CurrentNetwork::CREDITS_T_ACTIVATION_HEIGHT.is_some() {
            (526, 1_596, 21_928, 24_050)
        } else {
            (526, 1_305, 21_928, 23_759)
        }
    );
    assert_eq!(wire[293], 2);
    assert_eq!(CurrentTransaction::from_bytes_le(&wire)?, transaction);

    body.signer = BuiltinAddress::Transparent(ml_dsa_address);
    body.action = BuiltinAction::Transfer { recipient: legacy, amount: 100_000_000 };
    body.base_fee = body.minimum_base_fee_for(BuiltinScheme::MlDsa65)?;
    assert!(SignedBuiltin::sign_p521(body.clone(), &p521).is_err());
    let transfer_out = SignedBuiltin::sign_ml_dsa_65(body.clone(), &ml_dsa)?;
    let transaction = CurrentTransaction::from_builtin(transfer_out)?;
    let wire = transaction.to_bytes_le()?;
    assert_eq!(wire[69], 2);
    assert_eq!(wire.len(), 5_555);
    assert_eq!(
        (
            body.storage_cost(BuiltinScheme::MlDsa65)?,
            body.finalize_cost()?,
            body.signature_cost(BuiltinScheme::MlDsa65)?,
            body.base_fee
        ),
        if CurrentNetwork::CREDITS_T_ACTIVATION_HEIGHT.is_some() {
            (5_555, 1_596, 4_889, 12_040)
        } else {
            (5_555, 1_305, 4_889, 11_749)
        }
    );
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
            body.base_fee =
                body.minimum_base_fee_for(if is_p521 { BuiltinScheme::P521 } else { BuiltinScheme::MlDsa65 })?;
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
            assert_eq!(wire.len(), 34 + expected_body.len() + if is_p521 { 233 } else { 5295 });
            assert_eq!(body.base_fee, expected_base_fee(name, body.signer, expected_body.len(), wire.len())?);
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
            (BuiltinAddress::Transparent(p521_address), 1, p521_address.as_bytes(), 233),
            (BuiltinAddress::Transparent(validator), 1, validator.as_bytes(), 5295),
        ] {
            body.signer = signer;
            let sign = |body| match signer {
                BuiltinAddress::Legacy(_) => SignedBuiltin::sign_legacy(body, &legacy_key, &mut TestRng::from_seed(1)),
                BuiltinAddress::Transparent(address) if address == p521_address => {
                    SignedBuiltin::sign_p521(body, &p521)
                }
                BuiltinAddress::Transparent(_) => SignedBuiltin::sign_ml_dsa_65(body, &ml_dsa),
            };
            let body_len = 121 + arguments.len() + signer_bytes.len();
            let wire_len = 34 + body_len + auth_size;
            body.base_fee = expected_base_fee(name, signer, body_len, wire_len)?;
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
            assert_eq!(body.minimum_base_fee_for(sign(body.clone())?.scheme())?, body.base_fee);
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
