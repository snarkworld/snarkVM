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

#![cfg(all(feature = "test-helpers", feature = "dev-network"))]
use anyhow::{Context, Result, ensure};
use snarkvm_console::{
    account::{Address, MlDsa65SigningKey, PrivateKey},
    network::{MainnetV0 as N, prelude::*},
    program::{Entry, Literal, Plaintext, ProgramID, Value},
};
use snarkvm_ledger::{
    RecordsFilter,
    test_helpers::{TestEnv, sample_test_env},
};
use snarkvm_ledger_block::{BuiltinAction, BuiltinAddress, BuiltinBody, SignedBuiltin, Transaction};
use snarkvm_synthesizer::program::{FinalizeStoreTrait, Program};

#[test]
#[ignore = "requires USDCX_SOURCE pointing to the four deployed programs"]
fn usdcx_after_migration() -> Result<()> {
    check_migration(false)
}

#[test]
#[ignore = "requires USDCX_SOURCE, substitutes a disposable compliance recipient on a separate ledger"]
fn usdcx_private_payment_with_test_auditor() -> Result<()> {
    check_migration(true)
}

fn check_migration(test_auditor: bool) -> Result<()> {
    use snarkvm_console::account::{RecordDecryptionKey, TAddress};
    use snarkvm_ledger_block::{AccountInput, HistoricalRecord, NoteAccount};
    const COMPLIANCE: &str = "aleo1l4s8l9fkl0rughvj0qzv3hduzr2ktpwgmwyue3ehkdrgtdl9vgys4xyw23";
    let rng = &mut TestRng::fixed(5902);
    let TestEnv { ledger, private_key, address, view_key, validators, .. } = sample_test_env(rng);
    let vm = ledger.vm();
    let genesis = ledger.latest_block().hash();
    let advance = |txs, rng: &mut TestRng| -> Result<_> {
        let block = ledger.prepare_advance_to_next_beacon_block_with_timestamp(
            &private_key,
            vec![],
            vec![],
            txs,
            ledger.latest_timestamp() + N::BLOCK_TIME as i64,
            rng,
        )?;
        ledger.advance_to_next_block(&block)?;
        Ok(block)
    };
    let submit = |what: &str, tx: Transaction<N>, rng: &mut TestRng| -> Result<()> {
        ledger.check_transaction_basic(&tx, None, rng)?;
        let id = tx.id();
        let b = advance(vec![tx], rng)?;
        ensure!(
            b.transactions().num_accepted() == 1,
            "{what} not accepted, rejected {}, aborted {:?}",
            b.transactions().num_rejected(),
            b.aborted_transaction_ids()
        );
        println!("USDCX accepted {what} height={} tx={id}", b.height());
        Ok(())
    };
    while ledger.latest_height() < 115 {
        advance(vec![], rng)?;
    }
    let store = vm.finalize_store();
    let source = std::path::PathBuf::from(std::env::var("USDCX_SOURCE")?);
    let id: ProgramID<N> = "usdcx_stablecoin.aleo".parse()?;
    let list: ProgramID<N> = "usdcx_freezelist.aleo".parse()?;
    let auditor_view = RecordDecryptionKey::generate(rng);
    let auditor_destination = auditor_view
        .destination(TAddress::from_ml_dsa_65_public_key(&MlDsa65SigningKey::generate(rng).public_key())?)?;
    let test_owner = auditor_destination.derived_address::<N>()?;
    for name in ["merkle_tree.aleo", "usdcx_multisig_core.aleo", "usdcx_freezelist.aleo", "usdcx_stablecoin.aleo"] {
        let mut code = std::fs::read_to_string(source.join(name))?;
        if test_auditor && name == "usdcx_stablecoin.aleo" {
            ensure!(code.contains(COMPLIANCE));
            code = code.replace(COMPLIANCE, &test_owner.to_string());
        }
        let program = code.parse::<Program<N>>()?;
        ensure!(program.id().to_string() == name);
        vm.process().lock().add_program_with_edition(&program, u16::from(*program.id() == id))?;
        for mapping in program.mappings().keys() {
            store.initialize_mapping(*program.id(), *mapping)?;
        }
    }
    println!("USDCX four programs loaded, substituted compliance owner={test_auditor}");
    let key = |a| Plaintext::from(Literal::Address(a));
    let balances = "balances".parse()?;
    store.insert_key_value(id, balances, key(address), "20000000u128".parse()?)?;
    store.insert_key_value(id, "pause".parse()?, "true".parse()?, "false".parse()?)?;
    // The deployed freeze list starts with the hash of a typed array containing a leaf tag and two zero fields.
    let empty = N::hash_psd4(&"[1field, 0field, 0field]".parse::<Value<N>>()?.to_fields()?)?;
    ensure!(
        std::fs::read_to_string(source.join("usdcx_freezelist.aleo"))?
            .contains(&format!("set {empty} into freeze_list_root[1u8];")),
        "Unexpected initial freeze-list root"
    );
    store.insert_key_value(list, "freeze_list_root".parse()?, "1u8".parse()?, Value::from(Literal::Field(empty)))?;
    store.insert_key_value(list, "block_height_window".parse()?, "true".parse()?, "100u32".parse()?)?;
    let balance = |a| -> Result<u128> {
        match store.get_value_confirmed(id, balances, &key(a))? {
            Some(Value::Plaintext(Plaintext::Literal(Literal::U128(n), _))) => Ok(*n),
            None => Ok(0),
            _ => bail!("invalid balance"),
        }
    };
    let recipient_key = PrivateKey::<N>::new(rng)?;
    let recipient = Address::try_from(&recipient_key)?;

    let payee = Value::from(Literal::Address(recipient));
    let public = vec![payee.clone(), "2000000u128".parse()?];
    let shield = vm.execute(
        &private_key,
        (id, "transfer_public_to_private"),
        [Value::from(Literal::Address(address)), "10000000u128".parse()?].into_iter(),
        None,
        0,
        None,
        rng,
    )?;
    let commitment = *shield.commitments().nth(1).context("Token commitment")?;
    submit("legacy transfer_public_to_private 10", shield, rng)?;
    let (_, token) = ledger
        .find_records(&view_key, RecordsFilter::Unspent)?
        .find(|(cm, _)| *cm == commitment)
        .context("missing Token")?;
    assert_eq!(balance(address)?, 10_000_000);
    let amount = |r: &snarkvm_console::program::Record<N, Plaintext<N>>| -> Result<u128> {
        match r.data().get(&"amount".parse::<snarkvm_console::program::Identifier<N>>()?) {
            Some(Entry::Private(Plaintext::Literal(Literal::U128(n), _))) => Ok(**n),
            _ => bail!("missing token amount"),
        }
    };
    assert_eq!(amount(&token)?, 10_000_000);
    let name = "Token".parse()?;
    assert!(HistoricalRecord::prepare(&recipient_key, id, name, &token, rng).is_err());
    let ticket = HistoricalRecord::prepare(&private_key, id, name, &token, rng)?.to_bytes_le()?;
    let ticket = HistoricalRecord::<N>::from_bytes_le(&ticket)?;
    let (_, seal, cert) = ticket.open(address, &id, &name, &token)?;
    assert!(HistoricalRecord::verify(seal + snarkvm_console::types::Field::one(), &cert).is_err());
    assert!(ticket.open(recipient, &id, &name, &token).is_err());
    assert!(ticket.open(address, &list, &name, &token).is_err());
    assert!(ticket.open(address, &id, &"Other".parse()?, &token).is_err());
    println!("USDCX pre-migration {} public=10 private=10 legacy_cm={commitment}", ledger.latest_height());
    let leaf = format!("{{siblings: [{}], leaf_index: 1u32}}", ["0field"; 16].join(", "));
    let proof = format!("[{leaf}, {leaf}]").parse()?;
    let private = vec![payee, "3000000u128".parse()?, Value::Record(token.clone()), proof];
    while ledger.latest_height() < 120 {
        advance(vec![], rng)?;
    }
    let signing = MlDsa65SigningKey::generate(rng);
    let body = |action| -> Result<_> {
        let mut b = BuiltinBody {
            network: N::ID,
            genesis,
            state_root: ledger.latest_state_root(),
            expires_at: 189,
            base_fee: 0,
            priority_fee: 0,
            salt: [12; 32],
            signer: BuiltinAddress::Legacy(address),
            action,
        };
        b.base_fee = b.minimum_base_fee()?;
        Ok(b)
    };
    let identity = TAddress::from_ml_dsa_65_public_key(&signing.public_key())?;
    let viewing = RecordDecryptionKey::generate(rng);
    let destination = viewing.destination(identity)?;
    let migration = SignedBuiltin::migrate_account(
        body(BuiltinAction::MigrateAccount { replacement: identity, sharing: destination.sharing_digest() })?,
        &private_key,
        &signing,
        &destination,
        rng,
    )?;
    submit("migrate_account", Transaction::from_builtin(migration)?, rng)?;

    while ledger.latest_height() < 161 {
        advance(vec![], rng)?;
    }
    assert_eq!(balance(address)?, 10_000_000);
    assert!(ledger.find_records(&view_key, RecordsFilter::Unspent)?.any(|(cm, r)| cm == commitment && r == token));
    println!("USDCX after migration height={} legacy public=10 unspent private=10", ledger.latest_height());
    let (_, path) = vm.alias_witness(address)?;
    let sender = NoteAccount { owner: address, destination: &destination, path: Some(&path) };
    let fresh = MlDsa65SigningKey::generate(rng);
    let target_view = RecordDecryptionKey::generate(rng);
    let target = target_view.destination(TAddress::from_ml_dsa_65_public_key(&fresh.public_key())?)?;
    let derived = target.derived_address::<N>()?;
    if test_auditor {
        let audit = NoteAccount { owner: test_owner, destination: &auditor_destination, path: None };
        let receiver = NoteAccount { owner: derived, destination: &target, path: None };
        let mut inputs = private;
        inputs[0] = Value::from(Literal::Address(derived));
        let transfer = vm.execute_with_account_inputs(
            sender,
            &signing,
            None,
            (id, "transfer_private".parse()?),
            inputs,
            &[AccountInput::Historical(&ticket)],
            &[audit, sender, receiver],
            rng,
        )?;
        let execution = transfer.execution().context("Missing private transfer")?;
        let audit_name = "ComplianceRecord".parse()?;
        let (report, _) =
            execution.open_account_record(0, audit_name, test_owner, &auditor_destination, &auditor_view)?;
        let (change, _) = execution.open_account_record(1, name, address, &destination, &viewing)?;
        let (payment, _) = execution.open_account_record(2, name, derived, &target, &target_view)?;
        assert_eq!(amount(&report)?, 3_000_000);
        for (field, owner) in [("sender", address), ("recipient", derived)] {
            assert_eq!(
                report.data().get(&field.parse::<snarkvm_console::program::Identifier<N>>()?),
                Some(&Entry::Private(key(owner)))
            );
        }
        assert_eq!(amount(&change)?, 7_000_000);
        assert_eq!(amount(&payment)?, 3_000_000);
        assert!(execution.open_account_record(0, audit_name, derived, &target, &target_view).is_err());
        let serial = *transfer.serial_numbers().next().context("Missing original serial")?;
        submit("private 3 with disposable auditor, 7 change", transfer.clone(), rng)?;
        assert!(ledger.contains_serial_number(&serial)?);
        assert!(ledger.check_transaction_basic(&transfer, None, rng).is_err());
        assert_eq!(balance(address)?, 10_000_000);
        return Ok(());
    }
    let tx = vm.execute_with_account(
        sender,
        &signing,
        None,
        (id, "transfer_public".parse()?),
        vec![Value::from(Literal::Address(derived)), "1000000u128".parse()?],
        &[],
        &[],
        rng,
    )?;
    assert_eq!(tx.fee_transition().context("missing fee")?.payer(), Some(address));
    submit("migrated transfer_public 1 to derived account, self-funded", tx, rng)?;
    assert_eq!(balance(derived)?, 1_000_000);
    let expected = 9_000_000;
    assert_eq!(balance(address)?, expected);
    let old_view = (*token.nonce() * *view_key).to_x_coordinate();
    assert_eq!(token.to_commitment(&id, &"Token".parse()?, &old_view)?, commitment);
    assert!(ledger.contains_commitment(&commitment)?);
    let new_commitment = token.account_commitment(&id, &"Token".parse()?, &old_view)?;
    assert_ne!(commitment, new_commitment);
    assert!(!ledger.contains_commitment(&new_commitment)?);
    println!("USDCX no migrated inclusion for historical Token, account_cm={new_commitment}");
    let reject = vm
        .execute_with_account(
            sender,
            &signing,
            None,
            (id, "transfer_private".parse()?),
            private.clone(),
            &[old_view],
            &[],
            rng,
        )
        .expect_err("Missing compliance, change and payee keys");
    println!("USDCX transfer_private without receiving keys refused: {reject:#}");
    let auditor: Address<N> = COMPLIANCE.parse()?;
    assert!(vm.account_destination(auditor)?.is_none());
    println!("USDCX ComplianceRecord has no registered destination in this fixture");

    let old_send = |name: &str, inputs: Vec<Value<N>>, rng: &mut TestRng| -> Result<Transaction<N>> {
        let tx = vm.execute(&private_key, (id, name), inputs.into_iter(), None, 0, None, rng)?;
        let before = balance(address)?;
        let b = advance(vec![tx.clone()], rng)?;
        assert_eq!(b.transactions().num_accepted(), 0);
        assert_eq!(balance(address)?, before);
        println!(
            "USDCX legacy self-funded {name}: accepted=0 rejected={} aborted={}",
            b.transactions().num_rejected(),
            b.aborted_transaction_ids().len()
        );
        let exec = tx.execution().context("expected execution")?.clone();
        let sponsor =
            vm.authorize_fee_public(&validators[2], *tx.base_fee_amount()?, 0, exec.to_execution_id()?, rng)?;
        let fee = vm.execute_fee_authorization(sponsor, None, rng)?;
        let tx = Transaction::from_execution(exec, Some(fee))?;
        println!("USDCX retrying old signature with separate sponsor");

        Ok(tx)
    };
    let tx = old_send("transfer_public", public, rng)?;
    ensure!(ledger.check_transaction_basic(&tx, None, rng).is_err(), "Migrated legacy signer accepted with a sponsor");
    assert_eq!(advance(vec![tx], rng)?.transactions().num_accepted(), 0);
    assert_eq!(balance(address)?, expected);
    assert_eq!(balance(recipient)?, 0);
    let tx = old_send("transfer_private", private, rng)?;
    let serial = *tx.serial_numbers().next().context("Missing legacy serial")?;
    let tag = *tx.tags().next().context("Missing legacy tag")?;
    ensure!(ledger.check_transaction_basic(&tx, None, rng).is_err(), "Legacy private spend accepted with sponsor");
    assert_eq!(advance(vec![tx], rng)?.transactions().num_accepted(), 0);
    assert!(!ledger.contains_serial_number(&serial)?);
    println!("USDCX sponsored legacy public and private transfers refused");
    let split = |amount: &str, rng: &mut TestRng| {
        vm.execute_with_account_inputs(
            sender,
            &signing,
            None,
            (id, "split".parse()?),
            vec![Value::Record(token.clone()), amount.parse()?],
            &[AccountInput::Historical(&ticket)],
            &[sender, sender],
            rng,
        )
    };
    let tx = split("3000000u128", rng)?;
    let duplicate = split("4000000u128", rng)?;
    assert_eq!(tx.serial_numbers().next(), Some(&serial));
    assert_eq!(tx.tags().next(), Some(&tag));
    assert_eq!(tx, Transaction::from_bytes_le(&tx.to_bytes_le()?)?);
    assert_eq!(tx, serde_json::from_str(&serde_json::to_string(&tx)?)?);
    let execution = tx.execution().context("Missing execution")?;
    let outputs = execution.scan_account_records(address, &destination, &viewing, &[name, name])?;
    assert_eq!(outputs.len(), 2);
    assert_eq!(amount(&outputs[0].1)?, 3_000_000);
    assert_eq!(amount(&outputs[1].1)?, 7_000_000);
    submit("migrated split of historical Token into 3 and 7", tx, rng)?;
    assert!(ledger.contains_serial_number(&serial)?);
    assert!(ledger.check_transaction_basic(&duplicate, None, rng).is_err());
    let join = vm.execute_with_account(
        sender,
        &signing,
        None,
        (id, "join".parse()?),
        outputs.iter().map(|(_, record, _)| Value::Record(record.clone())).collect(),
        &[outputs[0].2, outputs[1].2],
        &[sender],
        rng,
    )?;
    let result =
        join.execution().context("Missing join")?.open_account_record(0, name, address, &destination, &viewing)?;
    assert_eq!(amount(&result.0)?, 10_000_000);
    submit("account join 10", join, rng)?;
    assert_eq!(balance(address)?, expected);
    Ok(())
}
