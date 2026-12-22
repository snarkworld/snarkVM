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
                if !self.is_enabled() {
                    return Err(ser::Error::custom("Inactive program owner version"));
                }
                let mut owner = serializer.serialize_struct(
                    "ProgramOwner",
                    if matches!(self, Self::Identity { previous: Some(_), .. } | Self::Transfer { .. }) {
                        4
                    } else {
                        2
                    },
                )?;
                match self {
                    Self::Legacy(address, signature) => {
                        owner.serialize_field("address", address)?;
                        owner.serialize_field("signature", signature)?;
                    }
                    Self::Transfer { genesis, previous, signature, successor } => {
                        owner.serialize_field("genesis", genesis)?;
                        owner.serialize_field("address", previous)?;
                        owner.serialize_field("signature", signature)?;
                        owner.serialize_field("successor", successor)?;
                    }
                    Self::Identity { genesis, signature, previous } => {
                        owner.serialize_field("genesis", genesis)?;
                        owner.serialize_field("identity_signature", &signature.to_string())?;
                        if let Some((address, signature)) = previous {
                            owner.serialize_field("address", address)?;
                            owner.serialize_field("signature", signature)?;
                        }
                    }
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

                if owner.get("successor").is_some() {
                    if N::CREDITS_T_ACTIVATION_HEIGHT.is_none() || owner.as_object().map(|m| m.len()) != Some(4) {
                        return Err(de::Error::custom("Invalid ownership transfer"));
                    }
                    return Ok(Self::Transfer {
                        genesis: DeserializeExt::take_from_value::<D>(&mut owner, "genesis")?,
                        previous: DeserializeExt::take_from_value::<D>(&mut owner, "address")?,
                        signature: DeserializeExt::take_from_value::<D>(&mut owner, "signature")?,
                        successor: DeserializeExt::take_from_value::<D>(&mut owner, "successor")?,
                    });
                }
                if owner.get("genesis").is_some() || owner.get("identity_signature").is_some() {
                    let handoff = owner.get("address").is_some();
                    if N::IDENTITY_SIGNATURE_HEIGHT.is_none()
                        || owner.as_object().map(|m| m.len()) != Some(if handoff { 4 } else { 2 })
                    {
                        return Err(de::Error::custom("Invalid identity owner"));
                    }
                    let genesis = DeserializeExt::take_from_value::<D>(&mut owner, "genesis")?;
                    let text: String = DeserializeExt::take_from_value::<D>(&mut owner, "identity_signature")?;
                    let signature = text.parse().map_err(de::Error::custom)?;
                    let previous = if handoff {
                        Some((
                            DeserializeExt::take_from_value::<D>(&mut owner, "address")?,
                            DeserializeExt::take_from_value::<D>(&mut owner, "signature")?,
                        ))
                    } else {
                        None
                    };
                    return Ok(Self::Identity { genesis, signature, previous });
                }
                // Recover the program owner.
                let owner = Self::from(
                    // Retrieve the address.
                    DeserializeExt::take_from_value::<D>(&mut owner, "address")?,
                    // Retrieve the signature.
                    DeserializeExt::take_from_value::<D>(&mut owner, "signature")?,
                );

                Ok(owner)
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
