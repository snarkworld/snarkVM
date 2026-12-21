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

use snarkvm_utilities::DeserializeExt;

impl<N: Network> Serialize for ProgramOwner<N> {
    /// Serializes the program owner into string or bytes.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match serializer.is_human_readable() {
            true => {
                let mut owner = serializer.serialize_struct(
                    "ProgramOwner",
                    if self.is_account() {
                        5
                    } else if self.alias.is_some() {
                        6
                    } else {
                        2
                    },
                )?;
                owner.serialize_field("address", &self.address)?;
                if let Some(signature) = &self.signature {
                    owner.serialize_field("signature", signature)?;
                }
                if let Some(alias) = &self.alias {
                    owner.serialize_field("genesis", &alias.genesis)?;
                    owner.serialize_field("program", &alias.program)?;
                    owner.serialize_field("public_key", alias.public_key.as_slice())?;
                    owner.serialize_field("authorization", alias.authorization.as_slice())?;
                }
                owner.end()
            }
            false => ToBytesSerializer::serialize_with_size_encoding(self, serializer),
        }
    }
}

impl<'de, N: Network> Deserialize<'de> for ProgramOwner<N> {
    /// Deserializes the owner from a string or bytes.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match deserializer.is_human_readable() {
            true => {
                // Parse the program owner from a string into a value.
                let mut owner = serde_json::Value::deserialize(deserializer)?;

                // Recover the program owner.
                let account = owner.get("signature").is_none();
                if account && N::CREDITS_ALIAS_FREEZE_HEIGHT.is_none() {
                    return Err(de::Error::custom("Account owners disabled"));
                }
                let alias =
                    if ["genesis", "program", "public_key", "authorization"].iter().any(|k| owner.get(k).is_some()) {
                        if N::CREDITS_T_ACTIVATION_HEIGHT.is_none()
                            || owner.as_object().map(|v| v.len()) != Some(if account { 5 } else { 6 })
                        {
                            return Err(de::Error::custom("Invalid program alias"));
                        }
                        let public_key: Vec<u8> = DeserializeExt::take_from_value::<D>(&mut owner, "public_key")?;
                        let authorization: Vec<u8> = DeserializeExt::take_from_value::<D>(&mut owner, "authorization")?;
                        Some(Box::new(ProgramAlias {
                            genesis: DeserializeExt::take_from_value::<D>(&mut owner, "genesis")?,
                            program: DeserializeExt::take_from_value::<D>(&mut owner, "program")?,
                            public_key: public_key
                                .try_into()
                                .map_err(|_| de::Error::custom("Invalid ML-DSA public key length"))?,
                            authorization: authorization
                                .try_into()
                                .map_err(|_| de::Error::custom("Invalid ML-DSA signature length"))?,
                        }))
                    } else {
                        None
                    };
                if account && alias.is_none() {
                    return Err(de::Error::custom("Missing account owner authorization"));
                }
                let address = DeserializeExt::take_from_value::<D>(&mut owner, "address")?;
                let signature =
                    if account { None } else { Some(DeserializeExt::take_from_value::<D>(&mut owner, "signature")?) };
                Ok(Self { address, signature, alias })
            }
            false => FromBytesDeserializer::<Self>::deserialize_with_size_encoding(deserializer, "program owner"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_serde_json() -> Result<()> {
        // Sample the program owner.
        let expected = test_helpers::sample_program_owner();

        // Serialize
        let expected_string = &expected.to_string();
        let candidate_string = serde_json::to_string(&expected)?;
        assert_eq!(expected, serde_json::from_str(&candidate_string)?);

        // Deserialize
        assert_eq!(expected, ProgramOwner::from_str(expected_string)?);
        assert_eq!(expected, serde_json::from_str(&candidate_string)?);

        Ok(())
    }

    #[test]
    fn test_bincode() -> Result<()> {
        // Sample the program owner.
        let expected = test_helpers::sample_program_owner();

        // Serialize
        let expected_bytes = expected.to_bytes_le()?;
        let expected_bytes_with_size_encoding = bincode::serialize(&expected)?;
        assert_eq!(&expected_bytes[..], &expected_bytes_with_size_encoding[8..]);

        // Deserialize
        assert_eq!(expected, ProgramOwner::read_le(&expected_bytes[..])?);
        assert_eq!(expected, bincode::deserialize(&expected_bytes_with_size_encoding[..])?);

        Ok(())
    }
}
