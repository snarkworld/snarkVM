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
use console::account::{ValidatorIdentity, ValidatorSignature};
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
    Vote,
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
                (Self::Transaction, "builtin" | "proofless_execution") => Some(Self::Builtin),
                (Self::Builtin, "body") => Some(Self::Body),
                (Self::Body, "vote") => Some(Self::Vote),
                _ => None,
            };
            let value = if let Some(nested) = nested {
                let field = map.next_value_seed(nested)?;
                duplicate = duplicate.or(field.duplicate);
                field.value
            } else if matches!(self, Self::Body) && key == "signatures" {
                let entries = map.next_value::<Vec<TransactionJson>>()?;
                let mut signatures = Vec::with_capacity(entries.len());
                for entry in entries {
                    duplicate = duplicate.or(entry.duplicate);
                    signatures.push(entry.value);
                }
                Value::Array(signatures)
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

impl<N: Network> BuiltinAddress<N> {
    fn canonical_string(self) -> String {
        match self {
            Self::Legacy(address) => address.to_string(),
            Self::Transparent(address) => address.to_string(),
        }
    }

    fn from_canonical_string(encoded: &str) -> Result<Self> {
        let address = if encoded.len() == TAddress::TEXT_LENGTH {
            Self::Transparent(encoded.parse()?)
        } else {
            Self::Legacy(encoded.parse()?)
        };
        ensure!(address.canonical_string() == encoded, "Noncanonical built-in address");
        Ok(address)
    }
}

impl<N: Network> SignedIntent<N> {
    pub(in crate::transaction) fn to_json(&self) -> Result<Value> {
        let body = &self.body;
        let mut authorization = Vec::with_capacity(self.scheme().authorization_size());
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
            "signer": body.signer.canonical_string(),
        });
        match body.action {
            IntentAction::ProtocolVote(ref vote) => {
                fields["vote"] = match vote.vote {
                    ProtocolVoteMessage::ProofSwitch(ProofSwitchVote {
                        network_id,
                        system,
                        action,
                        nonce,
                        expires,
                    }) => {
                        json!({"network_id":network_id,"system":system.name(),"action":action,"nonce":nonce,"expires":expires})
                    }
                    ProtocolVoteMessage::DeploymentFreeze(FreezeVote {
                        network_id,
                        duration,
                        action,
                        nonce,
                        expires,
                    }) => {
                        json!({"network_id":network_id,"duration":duration,"action":action,"nonce":nonce,"expires":expires})
                    }
                };
                fields["signatures"] = vote
                    .entries
                    .iter()
                    .map(|(address, sig)| match sig {
                        ValidatorSignature::Legacy(s) => json!({"kind":0,"address":address,"signature":s}),
                        ValidatorSignature::Transparent(s) => {
                            json!({"kind":1,"address":address,"signature":s.to_string()})
                        }
                    })
                    .collect();
            }
            IntentAction::Call(ref call) => {
                fields["program"] = json!(call.program_id);
                fields["edition"] = json!(call.edition);
                fields["inputs"] = json!(call.inputs);
            }
        }
        Ok(json!({ "body": fields, "authorization": authorization }))
    }

    pub(in crate::transaction) fn from_json<'de, D: Deserializer<'de>>(mut value: Value) -> Result<Self, D::Error> {
        let mut fields: Value = DeserializeExt::take_from_value::<D>(&mut value, "body")?;
        let signer: String = DeserializeExt::take_from_value::<D>(&mut fields, "signer")?;
        let function: String = DeserializeExt::take_from_value::<D>(&mut fields, "function")?;
        let action = IntentAction::from_json::<D>(&function, &mut fields)?;
        check_fields::<D::Error>(&value, |field| matches!(field, "body" | "authorization"))?;
        let body = IntentBody {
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
        let mut reader = bytes.as_slice();
        let authorization = IntentAuthorization::read_le(body.signer, &mut reader).map_err(de::Error::custom)?;
        if !reader.is_empty() {
            return Err(de::Error::custom("Invalid built-in authorization size"));
        }
        Ok(Self { body, authorization })
    }
}

impl<N: Network> IntentAction<N> {
    fn from_json<'de, D: Deserializer<'de>>(function: &str, fields: &mut Value) -> Result<Self, D::Error> {
        let (action, arguments): (_, &[_]) = match function {
            "protocol_vote" => {
                let mut vote: Value = DeserializeExt::take_from_value::<D>(fields, "vote")?;
                let freeze = vote.get("duration").is_some();
                check_fields::<D::Error>(&vote, |key| {
                    matches!(key, "network_id" | "action" | "nonce" | "expires")
                        || key == if freeze { "duration" } else { "system" }
                })?;
                let network_id = DeserializeExt::take_from_value::<D>(&mut vote, "network_id")?;
                let action = DeserializeExt::take_from_value::<D>(&mut vote, "action")?;
                let nonce = DeserializeExt::take_from_value::<D>(&mut vote, "nonce")?;
                let expires = DeserializeExt::take_from_value::<D>(&mut vote, "expires")?;
                let message = if freeze {
                    let duration = DeserializeExt::take_from_value::<D>(&mut vote, "duration")?;
                    ProtocolVoteMessage::DeploymentFreeze(FreezeVote { network_id, action, duration, nonce, expires })
                } else {
                    let system: String = DeserializeExt::take_from_value::<D>(&mut vote, "system")?;
                    let system = ProofSystem::from_name(&system).map_err(de::Error::custom)?;
                    ProtocolVoteMessage::ProofSwitch(ProofSwitchVote { network_id, action, system, nonce, expires })
                };
                let signatures: Vec<Value> = DeserializeExt::take_from_value::<D>(fields, "signatures")?;
                if signatures.len() > MAX_PROTOCOL_VOTE_ENTRIES {
                    return Err(de::Error::custom("Too many vote entries"));
                }
                let mut entries = Vec::with_capacity(signatures.len());
                for mut entry in signatures {
                    check_fields::<D::Error>(&entry, |key| matches!(key, "kind" | "address" | "signature"))?;
                    let kind: u8 = DeserializeExt::take_from_value::<D>(&mut entry, "kind")?;
                    let address: String = DeserializeExt::take_from_value::<D>(&mut entry, "address")?;
                    let signature: String = DeserializeExt::take_from_value::<D>(&mut entry, "signature")?;
                    entries.push(
                        match (kind, BuiltinAddress::from_canonical_string(&address).map_err(de::Error::custom)?) {
                            (0, BuiltinAddress::Legacy(a)) => (
                                ValidatorIdentity::Legacy(a),
                                ValidatorSignature::Legacy(signature.parse().map_err(de::Error::custom)?),
                            ),
                            (1, BuiltinAddress::Transparent(a)) => (
                                ValidatorIdentity::Transparent(a),
                                ValidatorSignature::Transparent(signature.parse().map_err(de::Error::custom)?),
                            ),
                            _ => return Err(de::Error::custom("Invalid vote kind")),
                        },
                    );
                }
                (Self::ProtocolVote(Box::new(ProtocolVote::new(message, entries).map_err(de::Error::custom)?)), &[
                    "vote",
                    "signatures",
                ])
            }
            _ => {
                let program: String = DeserializeExt::take_from_value::<D>(fields, "program")?;
                let program_id = canonical_str::<D::Error, ProgramID<N>>(&program, "program")?;
                let function_name = canonical_str::<D::Error, Identifier<N>>(function, "function")?;
                let edition = DeserializeExt::take_from_value::<D>(fields, "edition")?;
                let inputs: Vec<String> = DeserializeExt::take_from_value::<D>(fields, "inputs")?;
                if inputs.len() > N::MAX_INPUTS {
                    return Err(de::Error::custom("Too many proof-less inputs"));
                }
                let inputs = inputs
                    .iter()
                    .map(|s| canonical_str::<D::Error, Plaintext<N>>(s, "inputs"))
                    .collect::<Result<Vec<_>, _>>()?;
                let call = ProoflessCall::new(program_id, edition, function_name, inputs).map_err(de::Error::custom)?;
                (Self::Call(call), &["program", "edition", "inputs"])
            }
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

/// Parses `encoded` and refuses a spelling other than its canonical one. The error names `field`.
fn canonical_str<E: de::Error, T: FromStr + Display>(encoded: &str, field: &str) -> Result<T, E>
where
    T::Err: Display,
{
    let value: T = encoded.parse().map_err(de::Error::custom)?;
    if value.to_string() != encoded {
        return Err(de::Error::custom(format!("Noncanonical proof-less transaction value in '{field}'")));
    }
    Ok(value)
}
