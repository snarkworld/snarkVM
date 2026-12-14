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
use serde_json::{Value, json};

impl<N: Network> BuiltinAddress<N> {
    fn canonical_string(self) -> String {
        match self {
            Self::Legacy(address) => address.to_string(),
            Self::Transparent(address) => address.to_string(),
        }
    }

    fn from_canonical_string(encoded: &str) -> Result<Self> {
        let address = if encoded.starts_with("aleot1") {
            Self::Transparent(encoded.parse()?)
        } else {
            Self::Legacy(encoded.parse()?)
        };
        ensure!(address.canonical_string() == encoded, "Noncanonical built-in address");
        Ok(address)
    }
}

impl<N: Network> SignedBuiltin<N> {
    pub(in crate::transaction) fn to_json(&self) -> Result<Value> {
        let body = &self.body;
        let mut authorization = Vec::with_capacity(body.authorization_size());
        self.authorization.write_le(body.signer, &mut authorization)?;
        Ok(json!({
            "body": {
                "function": body.function()?.name(),
                "network": body.network,
                "genesis": body.genesis,
                "state_root": body.state_root,
                "expires_at": body.expires_at,
                "base_fee": body.base_fee,
                "priority_fee": body.priority_fee,
                "salt": body.salt,
                "signer": body.signer.canonical_string(),
                "recipient": body.recipient.canonical_string(),
                "amount": body.amount,
            },
            "authorization": authorization,
        }))
    }

    pub(in crate::transaction) fn from_json<'de, D: Deserializer<'de>>(mut value: Value) -> Result<Self, D::Error> {
        let mut fields: Value = DeserializeExt::take_from_value::<D>(&mut value, "body")?;
        let signer: String = DeserializeExt::take_from_value::<D>(&mut fields, "signer")?;
        let recipient: String = DeserializeExt::take_from_value::<D>(&mut fields, "recipient")?;
        let function: String = DeserializeExt::take_from_value::<D>(&mut fields, "function")?;
        let body = BuiltinBody {
            network: DeserializeExt::take_from_value::<D>(&mut fields, "network")?,
            genesis: DeserializeExt::take_from_value::<D>(&mut fields, "genesis")?,
            state_root: DeserializeExt::take_from_value::<D>(&mut fields, "state_root")?,
            expires_at: DeserializeExt::take_from_value::<D>(&mut fields, "expires_at")?,
            base_fee: DeserializeExt::take_from_value::<D>(&mut fields, "base_fee")?,
            priority_fee: DeserializeExt::take_from_value::<D>(&mut fields, "priority_fee")?,
            salt: DeserializeExt::take_from_value::<D>(&mut fields, "salt")?,
            signer: BuiltinAddress::from_canonical_string(&signer).map_err(de::Error::custom)?,
            recipient: BuiltinAddress::from_canonical_string(&recipient).map_err(de::Error::custom)?,
            amount: DeserializeExt::take_from_value::<D>(&mut fields, "amount")?,
        };
        if body.function().map_err(de::Error::custom)?.name() != function {
            return Err(de::Error::custom("Built-in function does not match the address kinds"));
        }
        let bytes: Vec<u8> = DeserializeExt::take_from_value::<D>(&mut value, "authorization")?;
        if bytes.len() != body.authorization_size() {
            return Err(de::Error::custom("Invalid built-in authorization size"));
        }
        let authorization = BuiltinAuthorization::read_le(body.signer, bytes.as_slice()).map_err(de::Error::custom)?;
        Ok(Self { body, authorization })
    }
}
