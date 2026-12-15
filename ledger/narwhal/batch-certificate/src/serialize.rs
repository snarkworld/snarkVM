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

impl<N: Network> Serialize for BatchCertificate<N> {
    /// Serializes the batch certificate to a JSON-string or buffer.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match serializer.is_human_readable() {
            true => {
                let genesis = self.genesis_hash();
                let mut state =
                    serializer.serialize_struct("BatchCertificate", if genesis.is_some() { 4 } else { 2 })?;
                if let Some(genesis) = genesis {
                    state.serialize_field("version", &2u8)?;
                    state.serialize_field("genesis", &genesis)?;
                }
                state.serialize_field("batch_header", &self.batch_header)?;
                if genesis.is_some() {
                    let signatures = self
                        .validator_signatures()
                        .map(ToBytes::to_bytes_le)
                        .collect::<Result<Vec<_>>>()
                        .map_err(ser::Error::custom)?;
                    state.serialize_field("signatures", &signatures)?;
                } else {
                    let signatures = self.signatures().collect::<Vec<_>>();
                    state.serialize_field("signatures", &signatures)?;
                }
                state.end()
            }
            false => ToBytesSerializer::serialize_with_size_encoding(self, serializer),
        }
    }
}

impl<'de, N: Network> Deserialize<'de> for BatchCertificate<N> {
    /// Deserializes the batch certificate from a JSON-string or buffer.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let mut value = serde_json::Value::deserialize(deserializer)?;
            if value.get("version").is_some() {
                let version: u8 = DeserializeExt::take_from_value::<D>(&mut value, "version")?;
                if version != 2 || N::CREDITS_T_STAKING_HEIGHT.is_none() {
                    return Err(de::Error::custom("Invalid batch certificate version"));
                }
                let header = DeserializeExt::take_from_value::<D>(&mut value, "batch_header")?;
                let genesis = DeserializeExt::take_from_value::<D>(&mut value, "genesis")?;
                let signatures: Vec<Vec<u8>> = DeserializeExt::take_from_value::<D>(&mut value, "signatures")?;
                if signatures.len() > Self::max_signatures() as usize {
                    return Err(de::Error::custom("Invalid number of signatures"));
                }
                let mut endorsements = IndexSet::with_capacity(signatures.len());
                for bytes in &signatures {
                    let mut bytes = bytes.as_slice();
                    let signature = ValidatorSignature::read_le(&mut bytes).map_err(de::Error::custom)?;
                    if !bytes.is_empty() {
                        return Err(de::Error::custom("Trailing bytes in batch certificate signature"));
                    }
                    if !endorsements.insert(signature) {
                        return Err(de::Error::custom("Duplicate signature in batch certificate"));
                    }
                }
                Self::from_transparent(header, genesis, endorsements, None)
            } else {
                Self::from(
                    DeserializeExt::take_from_value::<D>(&mut value, "batch_header")?,
                    DeserializeExt::take_from_value::<D>(&mut value, "signatures")?,
                )
            }
            .map_err(de::Error::custom)
        } else {
            FromBytesUncheckedDeserializer::<BatchFrame<Self>>::deserialize_with_size_encoding(
                deserializer,
                "batch certificate",
            )
            .map(|frame| frame.0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_serde_json<
        T: Serialize + for<'a> Deserialize<'a> + Debug + Display + PartialEq + Eq + FromStr + ToBytes + FromBytes,
    >(
        expected: T,
    ) {
        // Serialize
        let expected_string = expected.to_string();
        let candidate_string = serde_json::to_string(&expected).unwrap();
        let candidate = serde_json::from_str::<T>(&candidate_string).unwrap();
        assert_eq!(expected, candidate);
        assert_eq!(expected_string, candidate_string);
        assert_eq!(expected_string, candidate.to_string());

        // Deserialize
        assert_eq!(expected, T::from_str(&expected_string).unwrap_or_else(|_| panic!("FromStr: {expected_string}")));
        assert_eq!(expected, serde_json::from_str(&candidate_string).unwrap());
    }

    fn check_bincode<
        T: Serialize + for<'a> Deserialize<'a> + Debug + Display + PartialEq + Eq + FromStr + ToBytes + FromBytes,
    >(
        expected: T,
    ) {
        // Serialize
        let expected_bytes = expected.to_bytes_le().unwrap();
        let expected_bytes_with_size_encoding = bincode::serialize(&expected).unwrap();
        assert_eq!(&expected_bytes[..], &expected_bytes_with_size_encoding[8..]);

        // Deserialize
        assert_eq!(expected, T::read_le(&expected_bytes[..]).unwrap());
        assert_eq!(expected, bincode::deserialize(&expected_bytes_with_size_encoding[..]).unwrap());
    }

    #[test]
    fn test_serde_json() {
        let rng = &mut TestRng::default();

        for expected in crate::test_helpers::sample_batch_certificates(rng) {
            check_serde_json(expected);
        }
    }

    #[test]
    fn test_bincode() {
        let rng = &mut TestRng::default();

        for expected in crate::test_helpers::sample_batch_certificates(rng) {
            check_bincode(expected);
        }
    }
}
