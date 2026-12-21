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

use super::*;
use serde_json::{Map, Value, json};

/// Tracks duplicate fields in the receipt, transaction, built-in envelope, and built-in body.
pub(crate) struct TransactionJson {
    pub(crate) value: Value,
    pub(crate) duplicate: Option<String>,
}

impl TransactionJson {
    pub(crate) fn deserialize_receipt<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(TransactionObject::Receipt)
    }
}

enum TransactionObject {
    Receipt,
    Transaction,
    Builtin,
    Body,
}

impl<'de> Deserialize<'de> for TransactionJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(TransactionObject::Transaction)
    }
}

impl<'de> de::DeserializeSeed<'de> for TransactionObject {
    type Value = TransactionJson;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for TransactionObject {
    type Value = TransactionJson;

    fn expecting(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("a transaction JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut fields = Map::new();
        let mut duplicate = None;
        while let Some(key) = map.next_key::<String>()? {
            let nested = match (&self, key.as_str()) {
                (Self::Receipt, "transaction") => Some(Self::Transaction),
                (Self::Transaction, "builtin") => Some(Self::Builtin),
                (Self::Builtin, "body") => Some(Self::Body),
                _ => None,
            };
            let value = if let Some(nested) = nested {
                let field = map.next_value_seed(nested)?;
                duplicate = duplicate.or(field.duplicate);
                field.value
            } else {
                map.next_value()?
            };
            if fields.contains_key(&key) {
                duplicate.get_or_insert_with(|| key.clone());
            }
            fields.insert(key, value);
        }
        Ok(TransactionJson { value: Value::Object(fields), duplicate })
    }
}

pub(crate) fn check_fields<E: de::Error>(value: &Value, allowed: impl Fn(&str) -> bool) -> Result<(), E> {
    let fields = value.as_object().ok_or_else(|| E::custom("Expected a built-in JSON object"))?;
    if let Some(field) = fields.keys().find(|field| !allowed(field)) {
        return Err(E::custom(format!("Unexpected built-in field '{field}'")));
    }
    Ok(())
}

impl<N: Network> SignedBuiltin<N> {
    pub(in crate::transaction) fn to_json(&self) -> Result<Value> {
        let body = &self.body;
        let mut authorization = Vec::with_capacity(body.authorization_size()?);
        self.authorization.write_le(body.signer, &mut authorization)?;
        let mut fields = json!({
            "function": body.function_name()?,
            "network": body.network,
            "genesis": body.genesis,
            "state_root": body.state_root,
            "expires_at": body.expires_at,
            "base_fee": body.base_fee,
            "priority_fee": body.priority_fee,
            "salt": body.salt,
            "signer": body.signer.to_string(),
        });
        match body.action {
            BuiltinAction::Transfer { recipient, amount } => {
                fields["recipient"] = json!(recipient.to_string());
                fields["amount"] = json!(amount);
            }
            BuiltinAction::BondValidator { withdrawal, amount, commission } => {
                fields["withdrawal"] = json!(withdrawal);
                fields["amount"] = json!(amount);
                fields["commission"] = json!(commission);
            }
            BuiltinAction::BondPublic { validator, withdrawal, amount } => {
                fields["validator"] = json!(validator);
                fields["withdrawal"] = json!(withdrawal);
                fields["amount"] = json!(amount);
            }
            BuiltinAction::UnbondPublic { staker, amount } => {
                fields["staker"] = json!(staker);
                fields["amount"] = json!(amount);
            }
            BuiltinAction::ClaimUnbondPublic { staker } => fields["staker"] = json!(staker),
            BuiltinAction::SetValidatorState { is_open } => fields["is_open"] = json!(is_open),
            BuiltinAction::BondLegacy { validator, withdrawal, amount } => {
                fields["validator"] = json!(validator);
                fields["withdrawal"] = json!(withdrawal.to_string());
                fields["amount"] = json!(amount);
            }
            BuiltinAction::UnbondLegacy { staker, amount } => {
                fields["staker"] = json!(staker);
                fields["amount"] = json!(amount);
            }
            BuiltinAction::ExecuteAccount { replacement, sharing, root, size, payload } => {
                fields["replacement"] = json!(replacement);
                fields["sharing"] = json!(sharing.as_slice());
                fields["root"] = json!(root);
                fields["size"] = json!(size);
                fields["payload"] = json!(payload);
            }
            BuiltinAction::TransferRecords { replacement, sharing, root, count, payload }
            | BuiltinAction::TransferNotes { replacement, sharing, root, count, payload } => {
                fields["replacement"] = json!(replacement);
                fields["sharing"] = json!(sharing.as_slice());
                fields["root"] = json!(root);
                fields["count"] = json!(count);
                fields["payload"] = json!(payload);
            }
            BuiltinAction::MigrateAccount { replacement, sharing }
            | BuiltinAction::PublishAccount { replacement, sharing } => {
                fields["replacement"] = json!(replacement);
                fields["sharing"] = json!(sharing.as_slice());
            }
            BuiltinAction::TransferAccount { replacement, sharing, root, recipient, amount } => {
                fields["replacement"] = json!(replacement);
                fields["sharing"] = json!(sharing.as_slice());
                fields["root"] = json!(root);
                fields["recipient"] = json!(recipient);
                fields["amount"] = json!(amount);
            }
            BuiltinAction::TransferPrivateMigrated { replacement, sharing, root, seal, transition, payload } => {
                fields["replacement"] = json!(replacement);
                fields["sharing"] = json!(sharing.as_slice());
                fields["root"] = json!(root);
                fields["seal"] = json!(seal);
                fields["transition"] = json!(transition);
                fields["payload"] = json!(payload);
            }
            BuiltinAction::RegisterAlias { replacement } => fields["replacement"] = json!(replacement),
            BuiltinAction::ProtectRecord { replacement, lock, seal } => {
                fields["replacement"] = json!(replacement);
                fields["lock"] = json!(lock);
                fields["seal"] = json!(seal);
            }
            BuiltinAction::TransferPrivateAlias { replacement, root, seal, transition, payload } => {
                fields["replacement"] = json!(replacement);
                fields["root"] = json!(root);
                fields["seal"] = json!(seal);
                fields["transition"] = json!(transition);
                fields["payload"] = json!(payload);
            }
            BuiltinAction::TransferAlias { replacement, root, recipient, amount } => {
                fields["replacement"] = json!(replacement);
                fields["root"] = json!(root);
                fields["recipient"] = json!(recipient.to_string());
                fields["amount"] = json!(amount);
            }
            BuiltinAction::ClaimLegacy { staker } => fields["staker"] = json!(staker),
        }
        Ok(json!({ "body": fields, "authorization": authorization }))
    }

    pub(in crate::transaction) fn from_json<'de, D: Deserializer<'de>>(mut value: Value) -> Result<Self, D::Error> {
        let mut fields: Value = DeserializeExt::take_from_value::<D>(&mut value, "body")?;
        let signer: String = DeserializeExt::take_from_value::<D>(&mut fields, "signer")?;
        let function: String = DeserializeExt::take_from_value::<D>(&mut fields, "function")?;
        let action = BuiltinAction::from_json::<D>(&function, &mut fields)?;
        if !matches!(action, BuiltinAction::Transfer { .. }) {
            check_fields::<D::Error>(&value, |field| matches!(field, "body" | "authorization"))?;
        }
        let body = BuiltinBody {
            network: DeserializeExt::take_from_value::<D>(&mut fields, "network")?,
            genesis: DeserializeExt::take_from_value::<D>(&mut fields, "genesis")?,
            state_root: DeserializeExt::take_from_value::<D>(&mut fields, "state_root")?,
            expires_at: DeserializeExt::take_from_value::<D>(&mut fields, "expires_at")?,
            base_fee: DeserializeExt::take_from_value::<D>(&mut fields, "base_fee")?,
            priority_fee: DeserializeExt::take_from_value::<D>(&mut fields, "priority_fee")?,
            salt: DeserializeExt::take_from_value::<D>(&mut fields, "salt")?,
            signer: BuiltinAddress::from_canonical_string(&signer).map_err(de::Error::custom)?,
            action,
        };
        if body.function_name().map_err(de::Error::custom)? != function {
            return Err(de::Error::custom("Built-in function does not match the address kinds"));
        }
        let bytes: Vec<u8> = DeserializeExt::take_from_value::<D>(&mut value, "authorization")?;
        if bytes.len() != body.authorization_size().map_err(de::Error::custom)? {
            return Err(de::Error::custom("Invalid built-in authorization size"));
        }
        let authorization = BuiltinAuthorization::read_le(&body, bytes.as_slice()).map_err(de::Error::custom)?;
        Ok(Self { body, authorization })
    }
}

impl<N: Network> BuiltinAction<N> {
    fn from_json<'de, D: Deserializer<'de>>(function: &str, fields: &mut Value) -> Result<Self, D::Error> {
        fn t_address<'de, D: Deserializer<'de>>(fields: &mut Value, field: &str) -> Result<TAddress, D::Error> {
            let encoded: String = DeserializeExt::take_from_value::<D>(fields, field)?;
            let address: TAddress = encoded.parse().map_err(de::Error::custom)?;
            if address.to_string() != encoded {
                return Err(de::Error::custom("Noncanonical built-in t-address"));
            }
            Ok(address)
        }

        fn legacy_address<'de, N: Network, D: Deserializer<'de>>(
            fields: &mut Value,
            field: &str,
        ) -> Result<Address<N>, D::Error> {
            let encoded: String = DeserializeExt::take_from_value::<D>(fields, field)?;
            let address: Address<N> = encoded.parse().map_err(de::Error::custom)?;
            if address.to_string() != encoded {
                return Err(de::Error::custom("Noncanonical built-in legacy address"));
            }
            Ok(address)
        }

        let field = |fields: &mut Value, name: &str| -> Result<Field<N>, D::Error> {
            let text: String = DeserializeExt::take_from_value::<D>(fields, name)?;
            let value: Field<N> = text.parse().map_err(de::Error::custom)?;
            if value.to_string() != text {
                return Err(de::Error::custom("Noncanonical field"));
            }
            Ok(value)
        };
        let sharing = |fields: &mut Value| -> Result<[u8; 64], D::Error> {
            let bytes: Vec<u8> = DeserializeExt::take_from_value::<D>(fields, "sharing")?;
            bytes.try_into().map_err(|_| de::Error::custom("Invalid sharing digest length"))
        };
        let (action, arguments): (_, &[_]) = match function {
            "transfer_in" | "transfer" | "transfer_out" => {
                let recipient: String = DeserializeExt::take_from_value::<D>(fields, "recipient")?;
                return Ok(Self::Transfer {
                    recipient: BuiltinAddress::from_canonical_string(&recipient).map_err(de::Error::custom)?,
                    amount: DeserializeExt::take_from_value::<D>(fields, "amount")?,
                });
            }
            "bond_validator" => (
                Self::BondValidator {
                    withdrawal: t_address::<D>(fields, "withdrawal")?,
                    amount: DeserializeExt::take_from_value::<D>(fields, "amount")?,
                    commission: DeserializeExt::take_from_value::<D>(fields, "commission")?,
                },
                &["withdrawal", "amount", "commission"],
            ),
            "bond_public" => (
                Self::BondPublic {
                    validator: t_address::<D>(fields, "validator")?,
                    withdrawal: t_address::<D>(fields, "withdrawal")?,
                    amount: DeserializeExt::take_from_value::<D>(fields, "amount")?,
                },
                &["validator", "withdrawal", "amount"],
            ),
            "unbond_public" => (
                Self::UnbondPublic {
                    staker: t_address::<D>(fields, "staker")?,
                    amount: DeserializeExt::take_from_value::<D>(fields, "amount")?,
                },
                &["staker", "amount"],
            ),
            "claim_unbond_public" => {
                (Self::ClaimUnbondPublic { staker: t_address::<D>(fields, "staker")? }, &["staker"])
            }
            "set_validator_state" => {
                (Self::SetValidatorState { is_open: DeserializeExt::take_from_value::<D>(fields, "is_open")? }, &[
                    "is_open",
                ])
            }
            "bond_legacy" => {
                let withdrawal: String = DeserializeExt::take_from_value::<D>(fields, "withdrawal")?;
                (
                    Self::BondLegacy {
                        validator: t_address::<D>(fields, "validator")?,
                        withdrawal: BuiltinAddress::from_canonical_string(&withdrawal).map_err(de::Error::custom)?,
                        amount: DeserializeExt::take_from_value::<D>(fields, "amount")?,
                    },
                    &["validator", "withdrawal", "amount"],
                )
            }
            "unbond_legacy" => (
                Self::UnbondLegacy {
                    staker: legacy_address::<N, D>(fields, "staker")?,
                    amount: DeserializeExt::take_from_value::<D>(fields, "amount")?,
                },
                &["staker", "amount"],
            ),
            "execute_account" => (
                Self::ExecuteAccount {
                    replacement: t_address::<D>(fields, "replacement")?,
                    sharing: sharing(fields)?,
                    root: field(fields, "root")?,
                    size: DeserializeExt::take_from_value::<D>(fields, "size")?,
                    payload: field(fields, "payload")?,
                },
                &["replacement", "sharing", "root", "size", "payload"],
            ),
            "transfer_records" => (
                Self::TransferRecords {
                    replacement: t_address::<D>(fields, "replacement")?,
                    sharing: sharing(fields)?,
                    root: field(fields, "root")?,
                    count: DeserializeExt::take_from_value::<D>(fields, "count")?,
                    payload: field(fields, "payload")?,
                },
                &["replacement", "sharing", "root", "count", "payload"],
            ),
            "transfer_notes" => (
                Self::TransferNotes {
                    replacement: t_address::<D>(fields, "replacement")?,
                    sharing: sharing(fields)?,
                    root: field(fields, "root")?,
                    count: DeserializeExt::take_from_value::<D>(fields, "count")?,
                    payload: field(fields, "payload")?,
                },
                &["replacement", "sharing", "root", "count", "payload"],
            ),
            "migrate_account" | "publish_account" => {
                let replacement = t_address::<D>(fields, "replacement")?;
                let sharing = sharing(fields)?;
                let action = if function == "migrate_account" {
                    Self::MigrateAccount { replacement, sharing }
                } else {
                    Self::PublishAccount { replacement, sharing }
                };
                (action, &["replacement", "sharing"])
            }
            "transfer_account" => (
                Self::TransferAccount {
                    replacement: t_address::<D>(fields, "replacement")?,
                    sharing: sharing(fields)?,
                    root: if fields.get("root") == Some(&Value::Null) { None } else { Some(field(fields, "root")?) },
                    recipient: legacy_address::<N, D>(fields, "recipient")?,
                    amount: DeserializeExt::take_from_value::<D>(fields, "amount")?,
                },
                &["replacement", "sharing", "root", "recipient", "amount"],
            ),
            "transfer_private_migrated" => (
                Self::TransferPrivateMigrated {
                    replacement: t_address::<D>(fields, "replacement")?,
                    sharing: sharing(fields)?,
                    root: field(fields, "root")?,
                    seal: field(fields, "seal")?,
                    transition: field(fields, "transition")?,
                    payload: field(fields, "payload")?,
                },
                &["replacement", "sharing", "root", "seal", "transition", "payload"],
            ),
            "register_alias" => {
                (Self::RegisterAlias { replacement: t_address::<D>(fields, "replacement")? }, &["replacement"])
            }
            "protect_record" => (
                Self::ProtectRecord {
                    replacement: t_address::<D>(fields, "replacement")?,
                    lock: field(fields, "lock")?,
                    seal: field(fields, "seal")?,
                },
                &["replacement", "lock", "seal"],
            ),
            "transfer_private_alias" => (
                Self::TransferPrivateAlias {
                    replacement: t_address::<D>(fields, "replacement")?,
                    root: field(fields, "root")?,
                    seal: field(fields, "seal")?,
                    transition: field(fields, "transition")?,
                    payload: field(fields, "payload")?,
                },
                &["replacement", "root", "seal", "transition", "payload"],
            ),
            "transfer_alias" => {
                let recipient: String = DeserializeExt::take_from_value::<D>(fields, "recipient")?;
                let root = field(fields, "root")?;
                (
                    Self::TransferAlias {
                        replacement: t_address::<D>(fields, "replacement")?,
                        root,
                        recipient: BuiltinAddress::from_canonical_string(&recipient).map_err(de::Error::custom)?,
                        amount: DeserializeExt::take_from_value::<D>(fields, "amount")?,
                    },
                    &["replacement", "root", "recipient", "amount"],
                )
            }
            "claim_legacy" => (Self::ClaimLegacy { staker: legacy_address::<N, D>(fields, "staker")? }, &["staker"]),
            _ => return Err(de::Error::custom("Invalid built-in function")),
        };
        check_fields::<D::Error>(fields, |field| {
            matches!(
                field,
                "function"
                    | "network"
                    | "genesis"
                    | "state_root"
                    | "expires_at"
                    | "base_fee"
                    | "priority_fee"
                    | "salt"
                    | "signer"
            ) || arguments.contains(&field)
        })?;
        Ok(action)
    }
}
