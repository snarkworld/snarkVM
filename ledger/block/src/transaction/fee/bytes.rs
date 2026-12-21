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

impl<N: Network> Fee<N> {
    /// Legacy proof bytes begin with version 1. An account fee prefixes the proof and authorization with version 2.
    pub fn stored_proof(&self) -> Result<Option<Vec<u8>>> {
        let Some(proof) = &self.proof else { return Ok(None) };
        let mut bytes = Vec::new();
        if self.account.is_some() {
            bytes.push(2);
        } else if self.legacy.is_some() {
            bytes.push(3);
        }
        proof.write_le(&mut bytes)?;
        if let Some(account) = self.account() {
            account.write_le(&mut bytes)?;
        }
        if let Some(binding) = self.legacy_signer() {
            binding.write_le(&mut bytes)?;
        }
        Ok(Some(bytes))
    }

    pub fn from_stored(transition: Transition<N>, root: N::StateRoot, proof: Option<Vec<u8>>) -> Result<Self> {
        let Some(bytes) = proof else { return Self::from(transition, root, None) };
        let mut input = bytes.as_slice();
        let account = input.first() == Some(&2);
        let legacy = input.first() == Some(&3);
        if account || legacy {
            input = &input[1..];
        }
        let mut fee = Self::from(transition, root, Some(Proof::read_le_unchecked(&mut input)?))?;
        if account {
            fee = fee.with_account(AccountExecution::read_le(&mut input)?)?;
        }
        if legacy {
            fee.attach_legacy_signer(LegacySigner::read_le(&mut input)?)?;
        }
        ensure!(input.is_empty(), "Trailing stored fee data");
        Ok(fee)
    }
}

impl<N: Network> FromBytes for Fee<N> {
    /// Reads the fee from a buffer, either with or without checking the data.
    fn read_le_with_unchecked<R: Read>(mut reader: R, unchecked: bool) -> IoResult<Self> {
        // Read the version.
        let version = u8::read_le(&mut reader)?;
        // Ensure the version is valid.
        if version != 1 && !(matches!(version, 2 | 3) && N::CREDITS_ALIAS_FREEZE_HEIGHT.is_some()) {
            return Err(error("Invalid fee version"));
        }
        // Read the transition.
        let transition = Transition::read_le_with_unchecked(&mut reader, unchecked)?;
        // Read the global state root.
        let global_state_root = N::StateRoot::read_le(&mut reader)?;
        // Read the proof variant.
        let proof_variant = u8::read_le(&mut reader)?;
        // Read the proof.
        let proof = match proof_variant {
            0 => None,
            1 => Some(Proof::read_le_with_unchecked(&mut reader, unchecked)?),
            _ => return Err(error(format!("Invalid proof variant '{proof_variant}'"))),
        };
        // Return the new `Fee` instance.
        let mut fee = Self::from(transition, global_state_root, proof).map_err(|e| error(e.to_string()))?;
        if version == 2 {
            fee.with_account(AccountExecution::read_le(reader)?).map_err(|e| error(e.to_string()))
        } else {
            if version == 3 {
                fee.attach_legacy_signer(LegacySigner::read_le(reader)?).map_err(|e| error(e.to_string()))?;
            }
            Ok(fee)
        }
    }

    /// Reads the fee from a buffer.
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_with_unchecked(reader, false)
    }

    /// Reads the fee from a buffer without checking the data.
    fn read_le_unchecked<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_with_unchecked(reader, true)
    }
}

impl<N: Network> ToBytes for Fee<N> {
    /// Writes the fee to a buffer.
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        // Write the version.
        (if self.account.is_some() {
            2u8
        } else if self.legacy.is_some() {
            3u8
        } else {
            1u8
        })
        .write_le(&mut writer)?;
        // Write the transition.
        self.transition.write_le(&mut writer)?;
        // Write the global state root.
        self.global_state_root.write_le(&mut writer)?;
        // Write the proof.
        match self.proof {
            None => 0u8.write_le(&mut writer)?,
            Some(ref proof) => {
                1u8.write_le(&mut writer)?;
                proof.write_le(&mut writer)?;
            }
        }
        if let Some(account) = self.account() {
            account.write_le(&mut writer)?;
        }
        if let Some(binding) = self.legacy_signer() {
            binding.write_le(&mut writer)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_fee_storage_is_unchanged() -> Result<()> {
        let rng = &mut TestRng::fixed(1024);
        for fee in [
            crate::transaction::fee::test_helpers::sample_fee_private_hardcoded(rng),
            crate::transaction::fee::test_helpers::sample_fee_public_hardcoded(rng),
        ] {
            let bytes = fee.stored_proof()?;
            assert_eq!(bincode::serialize(&fee.proof())?, bincode::serialize(&bytes)?);
            assert_eq!(fee, Fee::from_stored(fee.transition().clone(), fee.global_state_root(), bytes)?);
        }
        Ok(())
    }

    #[test]
    fn test_bytes() -> Result<()> {
        let rng = &mut TestRng::default();

        // Construct a new private fee.
        let expected = crate::transaction::fee::test_helpers::sample_fee_private_hardcoded(rng);

        // Check the byte representation.
        let expected_bytes = expected.to_bytes_le()?;
        assert_eq!(expected, Fee::read_le(&expected_bytes[..])?);
        assert_eq!(expected, Fee::read_le_unchecked(&expected_bytes[..])?);

        // Construct a new public fee.
        let expected = crate::transaction::fee::test_helpers::sample_fee_public_hardcoded(rng);

        // Check the byte representation.
        let expected_bytes = expected.to_bytes_le()?;
        assert_eq!(expected, Fee::read_le(&expected_bytes[..])?);
        assert_eq!(expected, Fee::read_le_unchecked(&expected_bytes[..])?);

        Ok(())
    }
}
